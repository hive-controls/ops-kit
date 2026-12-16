package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/providers"
	"github.com/hive-controls/ops-kit/internal/secrets"
)

const (
	providerDefaultTimeout   = 60 * time.Second
	providerMaxJSONBytes     = 4 << 20
	providerMaxContentChars  = 64000
	providerAnthropicVersion = "2023-06-01"
)

func registerProviderTools(srv *Server, d *ServerDeps) {
	cat, _, err := loadProvidersCatalog(d)
	if err != nil {
		// Surface malformed providers.yaml via ops_providers without registering assign/decide.
		registerOpsProvidersTool(srv, d)
		return
	}
	if cat == nil {
		return
	}
	var hasProvider, hasAssign, hasDecide bool
	for _, p := range cat.Providers {
		if p.Enabled != nil && !*p.Enabled {
			continue
		}
		hasProvider = true
		for _, m := range p.Models {
			caps := providers.EffectiveCapabilities(p, m)
			if providerHasCap(caps, "assign") || providerHasCap(caps, "chat") {
				hasAssign = true
			}
			if providerHasCap(caps, "decide") {
				hasDecide = true
			}
		}
	}
	if hasProvider {
		registerOpsProvidersTool(srv, d)
	}
	if hasAssign {
		registerOpsAssignTool(srv, d)
	}
	if hasDecide {
		registerOpsDecideTool(srv, d)
	}
}

func registerOpsProvidersTool(srv *Server, d *ServerDeps) {
	srv.RegisterTool(ToolDef{
		Name:        "ops_providers",
		Description: "Read configured LLM/API providers, models, pricing, limits, secret_ref names, and connection snippets (read-only).",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"action":     map[string]any{"type": "string", "enum": []string{"list", "get", "snippet"}},
				"provider":   map[string]any{"type": "string"},
				"model":      map[string]any{"type": "string"},
				"capability": map[string]any{"type": "string"},
				"tier":       map[string]any{"type": "string", "enum": []string{"xhigh", "high", "standard", "low", "xlow"}},
				"client":     map[string]any{"type": "string", "enum": []string{"curl", "opencode", "codex", "claude", "sdk-python", "sdk-ts"}},
			},
		},
		Handler: func(ctx context.Context, raw json.RawMessage) CallResult {
			_ = ctx
			args, err := decodeArgs[struct {
				Action     string `json:"action"`
				Provider   string `json:"provider"`
				Model      string `json:"model"`
				Capability string `json:"capability"`
				Tier       string `json:"tier"`
				Client     string `json:"client"`
			}](raw)
			if err != nil {
				return ErrorResult(err.Error())
			}

			cat, src, err := loadProvidersCatalog(d)
			if err != nil {
				return ErrorResult("ops_providers: " + RedactDLP(err.Error()))
			}
			action := strings.ToLower(strings.TrimSpace(args.Action))
			if action == "" {
				action = "list"
			}

			switch action {
			case "list":
				if cat == nil || len(cat.Providers) == 0 {
					return TextResult("No providers.yaml configured. Run `opskit fleet init` or populate <config-dir>/providers.yaml (or <overlay>/providers.yaml).")
				}
				wantCap := strings.ToLower(strings.TrimSpace(args.Capability))
				wantTier := strings.ToLower(strings.TrimSpace(args.Tier))
				type listedProvider struct {
					Name         string                      `json:"name"`
					Kind         string                      `json:"kind,omitempty"`
					Protocol     string                      `json:"protocol,omitempty"`
					BaseURL      string                      `json:"base_url,omitempty"`
					EnvVar       string                      `json:"env_var,omitempty"`
					SecretRef    string                      `json:"secret_ref,omitempty"`
					Capabilities []string                    `json:"capabilities,omitempty"`
					Enabled      bool                        `json:"enabled"`
					Notes        string                      `json:"notes,omitempty"`
					Models       []formats.ProviderModelSpec `json:"models,omitempty"`
				}
				var entries []listedProvider
				for _, p := range cat.Providers {
					enabled := p.Enabled == nil || *p.Enabled
					var filteredModels []formats.ProviderModelSpec
					for _, m := range p.Models {
						if wantTier != "" && strings.ToLower(strings.TrimSpace(m.Tier)) != wantTier {
							continue
						}
						if wantCap != "" && !providerHasCap(providers.EffectiveCapabilities(p, m), wantCap) {
							continue
						}
						filteredModels = append(filteredModels, m)
					}
					if wantCap != "" || wantTier != "" {
						if !enabled {
							continue
						}
						if len(filteredModels) == 0 && !(wantTier == "" && wantCap != "" && providerHasCap(p.Capabilities, wantCap) && len(p.Models) == 0) {
							continue
						}
					}
					entries = append(entries, listedProvider{
						Name:         p.Name,
						Kind:         p.Kind,
						Protocol:     p.Protocol,
						BaseURL:      p.BaseURL,
						EnvVar:       providers.EnvVarForProvider(p),
						SecretRef:    p.SecretRef,
						Capabilities: p.Capabilities,
						Enabled:      enabled,
						Notes:        p.Notes,
						Models:       filteredModels,
					})
				}
				payload := map[string]any{
					"source":    src,
					"providers": entries,
				}
				b, _ := json.MarshalIndent(payload, "", "  ")
				return TextResult(RedactDLP(string(b)))

			case "get":
				pName := strings.TrimSpace(args.Provider)
				if pName == "" {
					return ErrorResult("ops_providers get requires provider")
				}
				p, ok := providers.FindProvider(cat, pName)
				if !ok {
					return ErrorResult(fmt.Sprintf("ops_providers: provider %q not found", pName))
				}
				b, _ := json.MarshalIndent(p, "", "  ")
				return TextResult(RedactDLP(string(b)))

			case "snippet":
				pName := strings.TrimSpace(args.Provider)
				if pName == "" {
					return ErrorResult("ops_providers snippet requires provider")
				}
				p, ok := providers.FindProvider(cat, pName)
				if !ok {
					return ErrorResult(fmt.Sprintf("ops_providers: provider %q not found", pName))
				}
				return TextResult(RedactDLP(providers.RenderSnippet(p, args.Model, args.Client)))

			default:
				return ErrorResult(fmt.Sprintf("ops_providers: unknown action %q (expected list, get, or snippet)", args.Action))
			}
		},
	})
}

func registerOpsAssignTool(srv *Server, d *ServerDeps) {
	srv.RegisterTool(ToolDef{
		Name:        "ops_assign",
		Description: "Consult or delegate a bounded prompt to a model configured in providers.yaml (chat/assign).",
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"prompt"},
			"properties": map[string]any{
				"prompt":      map[string]any{"type": "string"},
				"system":      map[string]any{"type": "string"},
				"model":       map[string]any{"type": "string"},
				"tier":        map[string]any{"type": "string", "enum": []string{"xhigh", "high", "standard", "low", "xlow"}},
				"temperature": map[string]any{"type": "number", "minimum": 0, "maximum": 2},
				"max_tokens":  map[string]any{"type": "integer", "minimum": 1, "maximum": 131072},
			},
		},
		Handler: func(ctx context.Context, raw json.RawMessage) CallResult {
			args, err := decodeArgs[struct {
				Prompt      string   `json:"prompt"`
				System      string   `json:"system"`
				Model       string   `json:"model"`
				Tier        string   `json:"tier"`
				Temperature *float64 `json:"temperature"`
				MaxTokens   int      `json:"max_tokens"`
			}](raw)
			if err != nil {
				return ErrorResult(err.Error())
			}
			if strings.TrimSpace(args.Prompt) == "" {
				return ErrorResult("ops_assign: prompt must not be empty")
			}
			cat, _, err := loadProvidersCatalog(d)
			if err != nil {
				return ErrorResult("ops_assign: " + RedactDLP(err.Error()))
			}
			resolved, err := providers.ResolveModel(cat, args.Model, "assign", args.Tier)
			if err != nil {
				return ErrorResult("ops_assign: " + RedactDLP(err.Error()))
			}
			res, err := invokeChatProtocol(ctx, d, resolved, args.System, args.Prompt, args.Temperature, args.MaxTokens, false)
			if err != nil {
				return ErrorResult("ops_assign: " + RedactDLP(err.Error()))
			}
			content, truncated := clampRunes(RedactDLP(res.Content), providerMaxContentChars)
			out := map[string]any{
				"provider":  resolved.Provider.Name,
				"model":     resolved.Model.ID,
				"protocol":  res.Protocol,
				"content":   content,
				"usage":     res.Usage,
				"truncated": truncated,
			}
			b, _ := json.MarshalIndent(out, "", "  ")
			return TextResult(string(b))
		},
	})
}

func registerOpsDecideTool(srv *Server, d *ServerDeps) {
	srv.RegisterTool(ToolDef{
		Name:        "ops_decide",
		Description: "Run a calibrated bounded decision (yes_no, choice, or rubric) via a configured decide-capable model.",
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"question"},
			"properties": map[string]any{
				"mode":     map[string]any{"type": "string", "enum": []string{"yes_no", "choice", "rubric"}},
				"question": map[string]any{"type": "string"},
				"choices":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				"rubric":   map[string]any{"type": "string"},
				"context":  map[string]any{"type": "string"},
				"model":    map[string]any{"type": "string"},
				"tier":     map[string]any{"type": "string", "enum": []string{"xhigh", "high", "standard", "low", "xlow"}},
			},
		},
		Handler: func(ctx context.Context, raw json.RawMessage) CallResult {
			args, err := decodeArgs[struct {
				Mode     string   `json:"mode"`
				Question string   `json:"question"`
				Choices  []string `json:"choices"`
				Rubric   string   `json:"rubric"`
				Context  string   `json:"context"`
				Model    string   `json:"model"`
				Tier     string   `json:"tier"`
			}](raw)
			if err != nil {
				return ErrorResult(err.Error())
			}
			mode := strings.ToLower(strings.TrimSpace(args.Mode))
			if mode == "" {
				mode = "yes_no"
			}
			if strings.TrimSpace(args.Question) == "" {
				return ErrorResult("ops_decide: question must not be empty")
			}
			if mode == "choice" && len(args.Choices) < 2 {
				return ErrorResult("ops_decide: choice mode requires at least 2 choices")
			}
			if mode != "yes_no" && mode != "choice" && mode != "rubric" {
				return ErrorResult(fmt.Sprintf("ops_decide: unsupported mode %q", args.Mode))
			}

			cat, _, err := loadProvidersCatalog(d)
			if err != nil {
				return ErrorResult("ops_decide: " + RedactDLP(err.Error()))
			}
			resolved, err := providers.ResolveModel(cat, args.Model, "decide", args.Tier)
			if err != nil {
				return ErrorResult("ops_decide: " + RedactDLP(err.Error()))
			}

			sysPrompt := "You are a calibrated decision engine. Respond ONLY with a valid JSON object matching this exact shape: {\"decision\": <string>, \"confidence\": <number 0..1>, \"probabilities\": {<label>: <number 0..1>}, \"rationale\": <concise string>}."
			var userPrompt strings.Builder
			fmt.Fprintf(&userPrompt, "Mode: %s\nQuestion: %s\n", mode, strings.TrimSpace(args.Question))
			if len(args.Choices) > 0 {
				fmt.Fprintf(&userPrompt, "Allowed choices: %s\n", strings.Join(args.Choices, ", "))
			}
			if strings.TrimSpace(args.Rubric) != "" {
				fmt.Fprintf(&userPrompt, "Rubric: %s\n", strings.TrimSpace(args.Rubric))
			}
			if strings.TrimSpace(args.Context) != "" {
				fmt.Fprintf(&userPrompt, "Context:\n%s\n", strings.TrimSpace(args.Context))
			}

			zeroTemp := 0.0
			res, err := invokeChatProtocol(ctx, d, resolved, sysPrompt, userPrompt.String(), &zeroTemp, 1024, true)
			if err != nil {
				return ErrorResult("ops_decide: " + RedactDLP(err.Error()))
			}

			var parsed struct {
				Decision      any                `json:"decision"`
				Confidence    *float64           `json:"confidence"`
				Probabilities map[string]float64 `json:"probabilities"`
				Rationale     string             `json:"rationale"`
			}
			cleaned := stripJSONCodeFence(res.Content)
			if err := json.Unmarshal([]byte(cleaned), &parsed); err != nil {
				clipped, _ := clampRunes(RedactDLP(res.Content), 2048)
				return ErrorResult(fmt.Sprintf("ops_decide: model returned non-JSON response: %s", clipped))
			}
			decisionStr := strings.TrimSpace(fmt.Sprint(parsed.Decision))
			if parsed.Decision == nil || decisionStr == "" {
				return ErrorResult("ops_decide: model JSON missing decision field")
			}

			out := map[string]any{
				"mode":          mode,
				"decision":      RedactDLP(decisionStr),
				"confidence":    parsed.Confidence,
				"probabilities": parsed.Probabilities,
				"rationale":     RedactDLP(strings.TrimSpace(parsed.Rationale)),
				"provider":      resolved.Provider.Name,
				"model":         resolved.Model.ID,
			}
			b, _ := json.MarshalIndent(out, "", "  ")
			return TextResult(string(b))
		},
	})
}

type chatProtocolResult struct {
	Protocol string
	Content  string
	Usage    any
}

func invokeChatProtocol(
	ctx context.Context,
	d *ServerDeps,
	resolved providers.ResolvedModel,
	systemPrompt, userPrompt string,
	temperature *float64,
	maxTokens int,
	jsonMode bool,
) (chatProtocolResult, error) {
	baseURL, err := validateProviderURL(d, resolved.Provider.BaseURL)
	if err != nil {
		return chatProtocolResult{}, err
	}
	token, err := resolveProviderSecret(ctx, d, resolved.Provider)
	if err != nil {
		return chatProtocolResult{}, err
	}
	client := httpClientForProvider(d, resolved.Provider)
	proto := strings.ToLower(strings.TrimSpace(resolved.Provider.Protocol))
	if proto == "" {
		proto = "openai-compat"
	}

	switch proto {
	case "openai-compat":
		msgs := make([]map[string]any, 0, 2)
		if strings.TrimSpace(systemPrompt) != "" {
			msgs = append(msgs, map[string]any{"role": "system", "content": systemPrompt})
		}
		msgs = append(msgs, map[string]any{"role": "user", "content": userPrompt})
		body := map[string]any{
			"model":    resolved.Model.ID,
			"messages": msgs,
		}
		if temperature != nil {
			body["temperature"] = *temperature
		}
		if maxTokens > 0 {
			body["max_tokens"] = maxTokens
		}
		if jsonMode {
			body["response_format"] = map[string]any{"type": "json_object"}
		}
		headers := buildBearerHeaders(resolved.Provider, token)
		status, respBytes, err := doProviderJSONRequest(ctx, client, strings.TrimRight(baseURL, "/")+"/chat/completions", headers, body, providerMaxJSONBytes)
		if err != nil {
			return chatProtocolResult{}, err
		}
		if status < 200 || status >= 300 {
			return chatProtocolResult{}, fmt.Errorf("HTTP %d: %s", status, truncateHTTPError(respBytes))
		}
		var resp struct {
			Choices []struct {
				Message struct {
					Content string `json:"content"`
				} `json:"message"`
			} `json:"choices"`
			Usage any `json:"usage"`
		}
		if err := json.Unmarshal(respBytes, &resp); err != nil {
			return chatProtocolResult{}, fmt.Errorf("decode openai response: %w", err)
		}
		if len(resp.Choices) == 0 {
			return chatProtocolResult{}, fmt.Errorf("empty choices in response")
		}
		return chatProtocolResult{Protocol: proto, Content: resp.Choices[0].Message.Content, Usage: resp.Usage}, nil

	case "anthropic-messages":
		tok := maxTokens
		if tok <= 0 {
			tok = 2048
		}
		body := map[string]any{
			"model":      resolved.Model.ID,
			"max_tokens": tok,
			"messages":   []map[string]any{{"role": "user", "content": userPrompt}},
		}
		if strings.TrimSpace(systemPrompt) != "" {
			body["system"] = systemPrompt
		}
		if temperature != nil {
			body["temperature"] = *temperature
		}
		headers := map[string]string{
			"anthropic-version": providerAnthropicVersion,
		}
		if token != "" {
			hdr := strings.TrimSpace(resolved.Provider.AuthHeader)
			if hdr == "" {
				hdr = "x-api-key"
			}
			headers[hdr] = token
		}
		status, respBytes, err := doProviderJSONRequest(ctx, client, strings.TrimRight(baseURL, "/")+"/v1/messages", headers, body, providerMaxJSONBytes)
		if err != nil {
			return chatProtocolResult{}, err
		}
		if status < 200 || status >= 300 {
			return chatProtocolResult{}, fmt.Errorf("HTTP %d: %s", status, truncateHTTPError(respBytes))
		}
		var resp struct {
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
			Usage any `json:"usage"`
		}
		if err := json.Unmarshal(respBytes, &resp); err != nil {
			return chatProtocolResult{}, fmt.Errorf("decode anthropic response: %w", err)
		}
		var textParts []string
		for _, c := range resp.Content {
			if c.Text != "" {
				textParts = append(textParts, c.Text)
			}
		}
		return chatProtocolResult{Protocol: proto, Content: strings.Join(textParts, "\n"), Usage: resp.Usage}, nil

	case "gemini-api":
		body := map[string]any{
			"contents": []map[string]any{
				{
					"role":  "user",
					"parts": []map[string]any{{"text": userPrompt}},
				},
			},
		}
		if strings.TrimSpace(systemPrompt) != "" {
			body["systemInstruction"] = map[string]any{
				"parts": []map[string]any{{"text": systemPrompt}},
			}
		}
		genCfg := map[string]any{}
		if temperature != nil {
			genCfg["temperature"] = *temperature
		}
		if maxTokens > 0 {
			genCfg["maxOutputTokens"] = maxTokens
		}
		if jsonMode {
			genCfg["responseMimeType"] = "application/json"
		}
		if len(genCfg) > 0 {
			body["generationConfig"] = genCfg
		}
		headers := map[string]string{}
		if token != "" {
			hdr := strings.TrimSpace(resolved.Provider.AuthHeader)
			if hdr == "" {
				hdr = "x-goog-api-key"
			}
			headers[hdr] = token
		}
		endpoint := fmt.Sprintf("%s/v1beta/models/%s:generateContent", strings.TrimRight(baseURL, "/"), url.PathEscape(resolved.Model.ID))
		status, respBytes, err := doProviderJSONRequest(ctx, client, endpoint, headers, body, providerMaxJSONBytes)
		if err != nil {
			return chatProtocolResult{}, err
		}
		if status < 200 || status >= 300 {
			return chatProtocolResult{}, fmt.Errorf("HTTP %d: %s", status, truncateHTTPError(respBytes))
		}
		var resp struct {
			Candidates []struct {
				Content struct {
					Parts []struct {
						Text string `json:"text"`
					} `json:"parts"`
				} `json:"content"`
			} `json:"candidates"`
			UsageMetadata any `json:"usageMetadata"`
		}
		if err := json.Unmarshal(respBytes, &resp); err != nil {
			return chatProtocolResult{}, fmt.Errorf("decode gemini response: %w", err)
		}
		if len(resp.Candidates) == 0 {
			return chatProtocolResult{}, fmt.Errorf("empty candidates in response")
		}
		var parts []string
		for _, pt := range resp.Candidates[0].Content.Parts {
			if pt.Text != "" {
				parts = append(parts, pt.Text)
			}
		}
		return chatProtocolResult{Protocol: proto, Content: strings.Join(parts, "\n"), Usage: resp.UsageMetadata}, nil

	default:
		return chatProtocolResult{}, fmt.Errorf("unsupported chat protocol %q for provider %q", proto, resolved.Provider.Name)
	}
}

func loadProvidersCatalog(d *ServerDeps) (*formats.ProvidersConfig, string, error) {
	return providers.Load(d.effectiveResolver())
}

func validateProviderURL(d *ServerDeps, rawURL string) (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(rawURL), "/")
	if trimmed == "" {
		return "", fmt.Errorf("provider has no base_url configured")
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || strings.TrimSpace(parsed.Host) == "" {
		return "", fmt.Errorf("invalid provider base_url %q", rawURL)
	}
	envLookup := d.EnvLookup
	if envLookup == nil {
		envLookup = os.LookupEnv
	}
	if v, ok := envLookup("OPSKIT_TEST_MODE"); ok {
		lv := strings.ToLower(strings.TrimSpace(v))
		if lv != "" && lv != "0" && lv != "false" && lv != "no" && !cockpit.IsLoopbackURL(trimmed) {
			return "", fmt.Errorf("refused non-loopback provider URL %q in test mode", trimmed)
		}
	}
	return trimmed, nil
}

func resolveProviderSecret(ctx context.Context, d *ServerDeps, p formats.ProviderSpec) (string, error) {
	envLookup := d.EnvLookup
	if envLookup == nil {
		envLookup = os.LookupEnv
	}
	if ref := strings.TrimSpace(p.SecretRef); ref != "" {
		reg, _, err := d.secretRegistryForEquip(false)
		if err != nil {
			return "", fmt.Errorf("resolve secret_ref (%s): %w", ref, err)
		}
		val, err := resolveSecretRefWithEnv(ctx, ref, envLookup, reg)
		if err != nil {
			return "", fmt.Errorf("resolve secret_ref (%s): %w", ref, err)
		}
		return val, nil
	}
	if key := strings.TrimSpace(p.EnvVar); key != "" {
		if val, ok := envLookup(key); ok {
			return strings.TrimSpace(val), nil
		}
	}
	return "", nil
}

func httpClientForProvider(d *ServerDeps, p formats.ProviderSpec) *http.Client {
	noRedirect := func(*http.Request, []*http.Request) error {
		return fmt.Errorf("redirects disabled for provider requests")
	}
	if d.HTTPClient != nil {
		cp := *d.HTTPClient
		if cp.CheckRedirect == nil {
			cp.CheckRedirect = noRedirect
		}
		return &cp
	}
	timeout := providerDefaultTimeout
	if p.TimeoutSeconds > 0 {
		timeout = time.Duration(p.TimeoutSeconds) * time.Second
	}
	return &http.Client{
		Timeout:       timeout,
		CheckRedirect: noRedirect,
	}
}

func buildBearerHeaders(p formats.ProviderSpec, token string) map[string]string {
	headers := map[string]string{}
	if token == "" {
		return headers
	}
	if hdr := strings.TrimSpace(p.AuthHeader); hdr != "" {
		headers[hdr] = token
		return headers
	}
	headers["Authorization"] = "Bearer " + token
	return headers
}

func doProviderJSONRequest(ctx context.Context, client *http.Client, endpoint string, headers map[string]string, body any, maxBytes int64) (int, []byte, error) {
	payload, err := json.Marshal(body)
	if err != nil {
		return 0, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	if int64(len(raw)) > maxBytes {
		return resp.StatusCode, nil, fmt.Errorf("response body exceeded %d byte limit", maxBytes)
	}
	return resp.StatusCode, raw, nil
}

func truncateHTTPError(raw []byte) string {
	msg := strings.Join(strings.Fields(RedactDLP(string(raw))), " ")
	if len(msg) > 200 {
		msg = msg[:197] + "..."
	}
	return msg
}

func stripJSONCodeFence(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(trimmed, "```") {
		if idx := strings.IndexByte(trimmed, '\n'); idx >= 0 {
			trimmed = trimmed[idx+1:]
		}
		trimmed = strings.TrimSuffix(strings.TrimSpace(trimmed), "```")
	}
	return strings.TrimSpace(trimmed)
}

func providerHasCap(caps []string, want string) bool {
	for _, c := range caps {
		if strings.ToLower(strings.TrimSpace(c)) == want {
			return true
		}
	}
	return false
}

func resolveSecretRefWithEnv(ctx context.Context, ref string, envLookup func(string) (string, bool), reg *secrets.Registry) (string, error) {
	if strings.HasPrefix(ref, "env.") {
		return secrets.NewEnvResolver(envLookup).Resolve(ctx, ref)
	}
	if reg != nil {
		return reg.Resolve(ctx, ref)
	}
	return secrets.NewRegistryWithEquipSecretsAndEnv(nil, envLookup).Resolve(ctx, ref)
}

func clampRunes(s string, maxChars int) (string, bool) {
	if maxChars <= 0 {
		return s, false
	}
	runes := []rune(s)
	if len(runes) <= maxChars {
		return s, false
	}
	return string(runes[:maxChars]), true
}
