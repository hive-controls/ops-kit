// Package mcp implements opskit's zero-dependency JSON-RPC 2.0 stdio MCP
// multiplexer, supporting protocol version 2024-11-05, binary self-staleness
// detection, DLP redaction, and strict notification/CRLF handling.
package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// ProtocolVersion is the MCP specification revision negotiated during initialize.
const ProtocolVersion = "2024-11-05"

// ToolHandler executes one registered MCP tool call.
type ToolHandler func(ctx context.Context, args json.RawMessage) CallResult

// ToolDef describes a tool exposed by tools/list.
type ToolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
	Handler     ToolHandler    `json:"-"`
}

// TextContent represents one MCP text block.
type TextContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// CallResult represents an MCP tools/call result object.
type CallResult struct {
	Content []TextContent `json:"content"`
	IsError bool          `json:"isError"`
}

// TextResult constructs a non-error CallResult.
func TextResult(text string) CallResult {
	return CallResult{
		Content: []TextContent{{Type: "text", Text: text}},
		IsError: false,
	}
}

// ErrorResult constructs an isError=true CallResult.
func ErrorResult(msg string) CallResult {
	return CallResult{
		Content: []TextContent{{Type: "text", Text: msg}},
		IsError: true,
	}
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

// Server serves JSON-RPC 2.0 MCP requests over line-delimited stdio streams.
type Server struct {
	name          string
	version       string
	tools         map[string]ToolDef
	exePath       string
	startupMtime  time.Time
	staleNotified bool
	onInitialize  func(context.Context, json.RawMessage)
	writeMu       sync.Mutex
}

// NewServer creates an MCP stdio server with startup binary mtime tracking.
func NewServer(name, version string) *Server {
	s := &Server{
		name:    name,
		version: version,
		tools:   make(map[string]ToolDef),
	}
	if exe, err := os.Executable(); err == nil {
		s.exePath = exe
		if info, err := os.Stat(exe); err == nil {
			s.startupMtime = info.ModTime()
		}
	}
	return s
}

// SetBinaryProbeForTest sets a custom executable path and startup mtime for staleness tests.
func (s *Server) SetBinaryProbeForTest(exePath string, startupMtime time.Time) {
	s.exePath = exePath
	s.startupMtime = startupMtime
	s.staleNotified = false
}

// RegisterTool adds a tool to the MCP registry.
func (s *Server) RegisterTool(def ToolDef) {
	s.tools[def.Name] = def
}

// SetInitializeHook installs a passive callback invoked with the raw JSON-RPC
// initialize params before responding.
func (s *Server) SetInitializeHook(fn func(context.Context, json.RawMessage)) {
	s.onInitialize = fn
}

// ToolNames returns sorted names of registered tools.
func (s *Server) ToolNames() []string {
	out := make([]string, 0, len(s.tools))
	for name := range s.tools {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// ToolsListJSON returns the exact deterministic JSON payload served for tools/list and tool count.
func (s *Server) ToolsListJSON() ([]byte, int, error) {
	names := s.ToolNames()
	defs := make([]ToolDef, 0, len(names))
	for _, n := range names {
		defs = append(defs, s.tools[n])
	}
	raw, err := json.Marshal(map[string]any{"tools": defs})
	if err != nil {
		return nil, 0, err
	}
	return raw, len(defs), nil
}

// Serve reads line-delimited JSON-RPC 2.0 messages until EOF or context cancellation.
func (s *Server) Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	if ctx == nil {
		ctx = context.Background()
	}
	type readItem struct {
		line []byte
		err  error
	}
	linesCh := make(chan readItem, 8)
	go func() {
		defer close(linesCh)
		reader := bufio.NewReaderSize(in, 64*1024)
		for {
			lineBytes, err := reader.ReadBytes('\n')
			var cp []byte
			if len(lineBytes) > 0 {
				cp = append([]byte(nil), lineBytes...)
			}
			select {
			case linesCh <- readItem{line: cp, err: err}:
			case <-ctx.Done():
				return
			}
			if err != nil {
				return
			}
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case item, ok := <-linesCh:
			if !ok {
				return nil
			}
			if item.err != nil && !errors.Is(item.err, io.EOF) {
				return item.err
			}
			trimmed := bytes.TrimSpace(item.line)
			if len(trimmed) > 0 {
				if err := s.handleLine(ctx, trimmed, out); err != nil {
					return err
				}
			}
			if errors.Is(item.err, io.EOF) {
				return nil
			}
		}
	}
}

func (s *Server) handleLine(ctx context.Context, line []byte, out io.Writer) error {
	var req rpcRequest
	if err := json.Unmarshal(line, &req); err != nil {
		return s.writeResponse(out, rpcResponse{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   &rpcError{Code: -32700, Message: "Parse error"},
		})
	}

	// JSON-RPC 2.0 §4.1: requests without "id" (notifications) receive ZERO response.
	hasID := len(bytes.TrimSpace(req.ID)) > 0

	if req.JSONRPC != "2.0" || strings.TrimSpace(req.Method) == "" {
		if !hasID {
			return nil
		}
		return s.writeResponse(out, rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32600, Message: "Invalid Request"},
		})
	}

	if !hasID {
		// Unrecognized or lifecycle notifications (e.g. notifications/initialized) must stay silent.
		return nil
	}

	switch req.Method {
	case "initialize":
		if s.onInitialize != nil {
			s.onInitialize(ctx, req.Params)
		}
		return s.writeResponse(out, rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": ProtocolVersion,
				"capabilities": map[string]any{
					"tools": map[string]any{"listChanged": false},
				},
				"serverInfo": map[string]any{
					"name":    s.name,
					"version": s.version,
				},
			},
		})

	case "ping":
		return s.writeResponse(out, rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{},
		})

	case "tools/list":
		names := s.ToolNames()
		defs := make([]ToolDef, 0, len(names))
		for _, n := range names {
			defs = append(defs, s.tools[n])
		}
		return s.writeResponse(out, rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"tools": defs},
		})

	case "tools/call":
		var params struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil || strings.TrimSpace(params.Name) == "" {
			return s.writeResponse(out, rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32602, Message: "Invalid params: name is required"},
			})
		}
		def, ok := s.tools[params.Name]
		if !ok || def.Handler == nil {
			return s.writeResponse(out, rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32601, Message: fmt.Sprintf("Unknown tool %q", params.Name)},
			})
		}
		rawArgs := params.Arguments
		if len(bytes.TrimSpace(rawArgs)) == 0 {
			rawArgs = json.RawMessage(`{}`)
		}
		res := def.Handler(ctx, rawArgs)
		s.finalizeResult(&res)
		return s.writeResponse(out, rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  res,
		})

	default:
		return s.writeResponse(out, rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: fmt.Sprintf("Method not found: %s", req.Method)},
		})
	}
}

func (s *Server) finalizeResult(res *CallResult) {
	if len(res.Content) == 0 {
		res.Content = []TextContent{{Type: "text", Text: ""}}
	}
	staleNote := s.stalenessNotice()
	for i := range res.Content {
		res.Content[i].Text = RedactDLP(res.Content[i].Text)
	}
	if staleNote != "" {
		res.Content[len(res.Content)-1].Text += staleNote
	}
}

func (s *Server) stalenessNotice() string {
	s.writeMu.Lock()
	already := s.staleNotified
	exePath := s.exePath
	startupMtime := s.startupMtime
	s.writeMu.Unlock()

	if already || exePath == "" || startupMtime.IsZero() {
		return ""
	}
	info, err := os.Stat(exePath)
	if err != nil {
		return ""
	}
	if !info.ModTime().Equal(startupMtime) {
		s.writeMu.Lock()
		if !s.staleNotified {
			s.staleNotified = true
			s.writeMu.Unlock()
			return fmt.Sprintf("\n\n[Note: opskit binary updated on disk at %s since this MCP process started; restart harness session to load the new version.]", info.ModTime().UTC().Format(time.RFC3339))
		}
		s.writeMu.Unlock()
	}
	return ""
}

func (s *Server) writeResponse(out io.Writer, resp rpcResponse) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(resp); err != nil {
		fallback := fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"error":{"code":-32603,"message":"internal encode error"}}`+"\n", safeIDJSON(resp.ID))
		buf.Reset()
		buf.WriteString(fallback)
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_, err := out.Write(buf.Bytes())
	return err
}

func safeIDJSON(id json.RawMessage) string {
	t := strings.TrimSpace(string(id))
	if t == "" {
		return "null"
	}
	return t
}
