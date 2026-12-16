package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"sync"

	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/policy"
)

// ProxyOptions configures opskit's policy-enforcing stdio MCP proxy.
type ProxyOptions struct {
	Command      string
	Args         []string
	RepoRoot     string
	OverridesDir string
	// Policy is the repository policy without its unapproved weakenings; Unapproved, ApprovalRoot and ApprovalErr
	// explain them in a block message (see policy.Request).
	Policy       formats.PolicyConfig
	Unapproved   []string
	ApprovalRoot string
	ApprovalErr  error
	DataDir      string
}

type proxyToolCallParams struct {
	Name      string `json:"name"`
	Arguments any    `json:"arguments"`
}

// ServeProxy spawns an upstream stdio MCP server directly via exec.CommandContext (zero shell),
// enforces path containment + secret-path + AST policy checks on every tools/call request
// before forwarding, and applies RedactDLP to upstream JSON-RPC responses.
func ServeProxy(ctx context.Context, opts ProxyOptions, stdin io.Reader, stdout, stderr io.Writer) error {
	if strings.TrimSpace(opts.Command) == "" {
		return fmt.Errorf("mcp proxy: upstream command is required")
	}

	cmd := exec.CommandContext(ctx, opts.Command, opts.Args...)
	upIn, err := cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("mcp proxy stdin pipe: %w", err)
	}
	upOut, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("mcp proxy stdout pipe: %w", err)
	}
	cmd.Stderr = stderr

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("mcp proxy start %q: %w", opts.Command, err)
	}

	var writeMu sync.Mutex
	writeClientLine := func(line []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		if _, err := stdout.Write(line); err != nil {
			return err
		}
		if len(line) == 0 || line[len(line)-1] != '\n' {
			if _, err := stdout.Write([]byte{'\n'}); err != nil {
				return err
			}
		}
		return nil
	}

	upErrCh := make(chan error, 1)
	go func() {
		scanner := bufio.NewScanner(upOut)
		scanner.Buffer(make([]byte, 0, 64*1024), 10*1024*1024)
		for scanner.Scan() {
			line := bytes.TrimRight(scanner.Bytes(), "\r\n")
			if len(bytes.TrimSpace(line)) == 0 {
				continue
			}
			redacted := redactProxyResponseLine(line)
			if err := writeClientLine(redacted); err != nil {
				upErrCh <- err
				return
			}
		}
		upErrCh <- scanner.Err()
	}()

	clientScanner := bufio.NewScanner(stdin)
	clientScanner.Buffer(make([]byte, 0, 64*1024), 10*1024*1024)
	for clientScanner.Scan() {
		if ctx.Err() != nil {
			break
		}
		rawLine := bytes.TrimRight(clientScanner.Bytes(), "\r\n")
		if len(bytes.TrimSpace(rawLine)) == 0 {
			continue
		}

		var req rpcRequest
		if err := json.Unmarshal(rawLine, &req); err == nil && req.Method == "tools/call" {
			if denyMsg, blocked := inspectProxyToolCall(opts, req.Params); blocked {
				resp := rpcResponse{
					JSONRPC: "2.0",
					ID:      req.ID,
					Result:  ErrorResult("blocked by opskit proxy: " + denyMsg),
				}
				encoded, err := json.Marshal(resp)
				if err != nil {
					return err
				}
				if err := writeClientLine(encoded); err != nil {
					return err
				}
				continue
			}
		}

		if _, err := upIn.Write(append(rawLine, '\n')); err != nil {
			break
		}
	}
	clientErr := clientScanner.Err()
	_ = upIn.Close()

	upErr := <-upErrCh
	waitErr := cmd.Wait()

	if ctx.Err() != nil {
		return ctx.Err()
	}
	if clientErr != nil {
		return clientErr
	}
	if upErr != nil {
		return upErr
	}
	return waitErr
}

func inspectProxyToolCall(opts ProxyOptions, rawParams json.RawMessage) (string, bool) {
	if len(bytes.TrimSpace(rawParams)) == 0 {
		return "", false
	}
	var params proxyToolCallParams
	if err := json.Unmarshal(rawParams, &params); err != nil {
		return fmt.Sprintf("invalid tools/call params: %v", err), true
	}

	var commands []string
	var explicitPaths []string
	var candidatePaths []string
	collectProxyArgs("", params.Arguments, &commands, &explicitPaths, &candidatePaths)

	for _, p := range explicitPaths {
		if paths.IsSecretPathResolved(opts.RepoRoot, p) {
			return fmt.Sprintf("[secret-file-access] protected secret path %q rejected", p), true
		}
		if strings.TrimSpace(opts.RepoRoot) != "" {
			if _, err := paths.ContainPath(opts.RepoRoot, p); err != nil {
				return fmt.Sprintf("[path-containment] %v", err), true
			}
		}
	}
	for _, p := range candidatePaths {
		if paths.IsSecretPathResolved(opts.RepoRoot, p) {
			return fmt.Sprintf("[secret-file-access] protected secret path %q rejected", p), true
		}
	}

	allPaths := make([]string, 0, len(explicitPaths)+len(candidatePaths))
	allPaths = append(allPaths, explicitPaths...)
	allPaths = append(allPaths, candidatePaths...)

	if len(commands) == 0 && len(allPaths) == 0 {
		return "", false
	}
	// One tool call is one decision: every command and path is evaluated together, so an override is consumed
	// only when the whole call is allowed.
	res := policy.Evaluate(policy.Request{
		ToolName:     params.Name,
		Commands:     commands,
		Paths:        allPaths,
		Cwd:          opts.RepoRoot,
		RepoRoot:     opts.RepoRoot,
		Policy:       opts.Policy,
		OverridesDir: opts.OverridesDir,
		DataDir:      opts.DataDir,
		Unapproved:   opts.Unapproved,
		ApprovalRoot: opts.ApprovalRoot,
		ApprovalErr:  opts.ApprovalErr,
	})
	if res.Decision == policy.DecisionDeny {
		return res.Reason, true
	}
	return "", false
}

func collectProxyArgs(key string, val any, commands, explicitPaths, candidatePaths *[]string) {
	switch v := val.(type) {
	case map[string]any:
		for k, child := range v {
			collectProxyArgs(k, child, commands, explicitPaths, candidatePaths)
		}
	case []any:
		for _, child := range v {
			collectProxyArgs(key, child, commands, explicitPaths, candidatePaths)
		}
	case string:
		trimmed := strings.TrimSpace(v)
		if trimmed == "" {
			return
		}
		lk := strings.ToLower(strings.TrimSpace(key))
		switch lk {
		case "command", "commandline", "cmd", "script":
			*commands = append(*commands, trimmed)
		case "file_path", "path", "targetfile", "target_file", "absolutepath", "directorypath", "paths", "uri", "target", "source", "destination", "filepath", "dir":
			*explicitPaths = append(*explicitPaths, trimmed)
		default:
			if paths.IsSecretPath(trimmed) || strings.HasPrefix(trimmed, "file://") || strings.HasPrefix(trimmed, "@") {
				*candidatePaths = append(*candidatePaths, trimmed)
			}
		}
	}
}

func redactProxyResponseLine(line []byte) []byte {
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil {
		return []byte(RedactDLP(string(line)))
	}
	scrubbed := scrubJSONStrings(doc)
	out, err := json.Marshal(scrubbed)
	if err != nil {
		return []byte(RedactDLP(string(line)))
	}
	return out
}

func scrubJSONStrings(v any) any {
	switch val := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(val))
		for k, item := range val {
			out[k] = scrubJSONStrings(item)
		}
		return out
	case []any:
		out := make([]any, len(val))
		for i, item := range val {
			out[i] = scrubJSONStrings(item)
		}
		return out
	case string:
		return RedactDLP(val)
	default:
		return v
	}
}
