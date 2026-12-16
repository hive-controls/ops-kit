package mcp_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/mcp"
)

func TestProviderCatalogToolsEndToEnd(t *testing.T) {
	root := t.TempDir()
	res := isolatedPaths(t, root)
	cfgDir, err := res.ConfigDir()
	if err != nil {
		t.Fatal(err)
	}
	repoDir := filepath.Join(root, "repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}

	const sentinelToken = "eyJ" + "hbGciOiJIUzI1NiJ9" + ".eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0" + ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"

	// 1. Dynamic capability gating: unconfigured server omits ops_providers/ops_assign/ops_decide.
	unconfSrv := mcp.NewConfiguredServer(&mcp.ServerDeps{
		Version:  "test",
		RepoRoot: repoDir,
		Resolver: res,
		EnvLookup: func(string) (string, bool) {
			return "", false
		},
	})
	for _, gated := range []string{"ops_providers", "ops_assign", "ops_decide"} {
		resp := callRPC(t, unconfSrv, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"`+gated+`","arguments":{}}}`)
		if _, hasErr := resp["error"]; !hasErr {
			t.Fatalf("expected %q to be unregistered when no providers.yaml exists, got %+v", gated, resp)
		}
	}

	// 2. Spin up loopback mock endpoints for OpenAI-compat, Anthropic, and Gemini.
	var sawOpenAIAuth, sawAnthKey, sawGemKey string

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawBody, _ := io.ReadAll(r.Body)
		switch r.URL.Path {
		case "/v1/chat/completions":
			sawOpenAIAuth = r.Header.Get("Authorization")
			if strings.Contains(string(rawBody), `"json_object"`) {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"choices": []map[string]any{
						{
							"message": map[string]any{
								"content": "```json\n{\"decision\":\"yes\",\"confidence\":0.91,\"probabilities\":{\"yes\":0.91,\"no\":0.09},\"rationale\":\"Clean diff and green tests.\"}\n```",
							},
						},
					},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{
					{"message": map[string]any{"content": "OpenAI reply; leaked=" + sentinelToken}},
				},
				"usage": map[string]any{"total_tokens": 42},
			})

		case "/anth/v1/messages":
			sawAnthKey = r.Header.Get("x-api-key")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"content": []map[string]any{
					{"type": "text", "text": "Anthropic review ok"},
				},
				"usage": map[string]any{"input_tokens": 10, "output_tokens": 5},
			})

		case "/gem/v1beta/models/gemini-test:generateContent":
			sawGemKey = r.Header.Get("x-goog-api-key")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"candidates": []map[string]any{
					{
						"content": map[string]any{
							"parts": []map[string]any{
								{"text": `{"decision":"option-b","confidence":0.82,"probabilities":{"option-a":0.18,"option-b":0.82},"rationale":"Better fit."}`},
							},
						},
					},
				},
			})

		case "/redir/chat/completions":
			w.Header().Set("Location", "https://external.example.invalid/steal")
			w.WriteHeader(http.StatusTemporaryRedirect)

		case "/nonjson-decide/chat/completions":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{
					{"message": map[string]any{"content": strings.Repeat("Z", 3000)}},
				},
			})

		default:
			http.NotFound(w, r)
		}
	})

	const mockBase = "http://127.0.0.1:8789"

	// Write overlay providers.yaml + test non-loopback in test mode.
	providersYAML := "version: 1\nproviders:\n" +
		"  - name: local-openai\n" +
		"    kind: llm\n" +
		"    protocol: openai-compat\n" +
		"    base_url: " + mockBase + "/v1\n" +
		"    env_var: DEMO_OAI_KEY\n" +
		"    secret_ref: env.DEMO_OAI_KEY\n" +
		"    capabilities: [chat, assign, decide]\n" +
		"    models:\n" +
		"      - id: oai-chat\n" +
		"        alias: fast\n" +
		"        tier: standard\n" +
		"        capabilities: [chat, assign, decide]\n" +
		"        context_window: 131072\n" +
		"  - name: mock-anth\n" +
		"    kind: llm\n" +
		"    protocol: anthropic-messages\n" +
		"    base_url: " + mockBase + "/anth\n" +
		"    env_var: DEMO_ANTH_KEY\n" +
		"    secret_ref: env.DEMO_ANTH_KEY\n" +
		"    capabilities: [assign]\n" +
		"    models:\n" +
		"      - id: anth-sonnet\n" +
		"        alias: reviewer\n" +
		"        tier: high\n" +
		"  - name: mock-gem\n" +
		"    kind: decision\n" +
		"    protocol: gemini-api\n" +
		"    base_url: " + mockBase + "/gem\n" +
		"    env_var: DEMO_GEM_KEY\n" +
		"    secret_ref: env.DEMO_GEM_KEY\n" +
		"    capabilities: [decide]\n" +
		"    models:\n" +
		"      - id: gemini-test\n" +
		"        alias: gem-judge\n" +
		"        tier: low\n" +
		"  - name: remote-blocked\n" +
		"    kind: llm\n" +
		"    protocol: openai-compat\n" +
		"    base_url: https://blocked.example.invalid/v1\n" +
		"    capabilities: [assign]\n" +
		"    models:\n" +
		"      - id: remote-only\n" +
		"  - name: redir-prov\n" +
		"    kind: llm\n" +
		"    protocol: openai-compat\n" +
		"    base_url: " + mockBase + "/redir\n" +
		"    env_var: DEMO_OAI_KEY\n" +
		"    secret_ref: env.DEMO_OAI_KEY\n" +
		"    capabilities: [assign]\n" +
		"    models:\n" +
		"      - id: redir-model\n" +
		"  - name: nonjson-prov\n" +
		"    kind: decision\n" +
		"    protocol: openai-compat\n" +
		"    base_url: " + mockBase + "/nonjson-decide\n" +
		"    capabilities: [decide]\n" +
		"    models:\n" +
		"      - id: bad-judge\n"
	if err := os.WriteFile(filepath.Join(cfgDir, "providers.yaml"), []byte(providersYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	envLookup := func(k string) (string, bool) {
		switch k {
		case "DEMO_OAI_KEY":
			return "oai-test-tok", true
		case "DEMO_ANTH_KEY":
			return "anth-test-tok", true
		case "DEMO_GEM_KEY":
			return "gem-test-tok", true
		case "OPSKIT_TEST_MODE":
			return "1", true
		default:
			return "", false
		}
	}

	srv := mcp.NewConfiguredServer(&mcp.ServerDeps{
		Version:  "test",
		RepoRoot: repoDir,
		Resolver: res,
		HTTPClient: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			return rec.Result(), nil
		})},
		EnvLookup: envLookup,
	})

	// 3. ops_providers list/get/snippet never resolve secrets.
	listTxt, isErr := callToolText(t, srv, 10, "ops_providers", map[string]any{"action": "list", "capability": "assign"})
	if isErr || !strings.Contains(listTxt, "local-openai") || !strings.Contains(listTxt, "mock-anth") {
		t.Fatalf("ops_providers list failed: err=%v txt=%s", isErr, listTxt)
	}
	for _, secret := range []string{"oai-test-tok", "anth-test-tok", "gem-test-tok"} {
		if strings.Contains(listTxt, secret) {
			t.Fatalf("ops_providers leaked secret %q in output:\n%s", secret, listTxt)
		}
	}
	snipTxt, isErr := callToolText(t, srv, 11, "ops_providers", map[string]any{"action": "snippet", "provider": "mock-anth", "client": "curl"})
	if isErr || !strings.Contains(snipTxt, "$DEMO_ANTH_KEY") || strings.Contains(snipTxt, "anth-test-tok") {
		t.Fatalf("ops_providers snippet unexpected: err=%v txt=%s", isErr, snipTxt)
	}

	// 4. ops_assign across openai-compat, anthropic-messages, and OPSKIT_TEST_MODE guard.
	assignTxt, isErr := callToolText(t, srv, 12, "ops_assign", map[string]any{"model": "fast", "prompt": "Say hello"})
	if isErr || sawOpenAIAuth != "Bearer oai-test-tok" || !strings.Contains(assignTxt, "OpenAI reply") {
		t.Fatalf("ops_assign openai failed: err=%v auth=%q txt=%s", isErr, sawOpenAIAuth, assignTxt)
	}
	anthTxt, isErr := callToolText(t, srv, 13, "ops_assign", map[string]any{"model": "reviewer", "prompt": "Review diff"})
	if isErr || sawAnthKey != "anth-test-tok" || !strings.Contains(anthTxt, "Anthropic review ok") {
		t.Fatalf("ops_assign anthropic failed: err=%v key=%q txt=%s", isErr, sawAnthKey, anthTxt)
	}
	if blkTxt, isErr := callToolText(t, srv, 14, "ops_assign", map[string]any{"model": "remote-only", "prompt": "hi"}); !isErr || !strings.Contains(blkTxt, "test mode") {
		t.Fatalf("expected OPSKIT_TEST_MODE non-loopback rejection, got err=%v txt=%s", isErr, blkTxt)
	}

	// 5. ops_decide yes_no (openai json_object + fence strip) and choice (gemini-api).
	decYes, isErr := callToolText(t, srv, 15, "ops_decide", map[string]any{"mode": "yes_no", "question": "Ship it?", "model": "fast"})
	if isErr || !strings.Contains(decYes, `"decision": "yes"`) {
		t.Fatalf("ops_decide yes_no failed: err=%v txt=%s", isErr, decYes)
	}
	decChoice, isErr := callToolText(t, srv, 16, "ops_decide", map[string]any{
		"mode":     "choice",
		"question": "Pick approach",
		"choices":  []string{"option-a", "option-b"},
		"model":    "gem-judge",
	})
	if isErr || sawGemKey != "gem-test-tok" || !strings.Contains(decChoice, `"decision": "option-b"`) {
		t.Fatalf("ops_decide choice failed: err=%v key=%q txt=%s", isErr, sawGemKey, decChoice)
	}

	// 6. Regression tests: DLP JWT scrubbing, redirect refusal, and clamped decide error.
	if strings.Contains(assignTxt, sentinelToken) {
		t.Fatalf("ops_assign output failed to RedactDLP JWT token:\n%s", assignTxt)
	}
	if redirTxt, isErr := callToolText(t, srv, 22, "ops_assign", map[string]any{"model": "redir-model", "prompt": "hi"}); !isErr || !strings.Contains(redirTxt, "redirects disabled") {
		t.Fatalf("expected redirect refusal error, got err=%v txt=%s", isErr, redirTxt)
	}
	if nonJSONTxt, isErr := callToolText(t, srv, 27, "ops_decide", map[string]any{"mode": "yes_no", "question": "q?", "model": "bad-judge"}); !isErr || len(nonJSONTxt) > 2200 {
		t.Fatalf("expected clamped non-JSON ops_decide error, got err=%v len=%d", isErr, len(nonJSONTxt))
	}
}

func TestProviderToolsCapabilityGating(t *testing.T) {
	t.Parallel()

	hasTool := func(srv *mcp.Server, name string) bool {
		for _, n := range srv.ToolNames() {
			if n == name {
				return true
			}
		}
		return false
	}

	makeSrv := func(yamlBody string) *mcp.Server {
		root := t.TempDir()
		res := isolatedPaths(t, root)
		cfgDir, err := res.ConfigDir()
		if err != nil {
			t.Fatal(err)
		}
		if yamlBody != "" {
			if err := os.WriteFile(filepath.Join(cfgDir, "providers.yaml"), []byte(yamlBody), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return mcp.NewConfiguredServer(&mcp.ServerDeps{
			Version:   "test",
			RepoRoot:  root,
			Resolver:  res,
			EnvLookup: func(string) (string, bool) { return "", false },
		})
	}

	// API-only provider without models -> only ops_providers registered.
	apiOnly := makeSrv("version: 1\nproviders:\n  - name: api-only\n    kind: api\n    protocol: http-json\n    base_url: https://api.example.com\n")
	if !hasTool(apiOnly, "ops_providers") || hasTool(apiOnly, "ops_assign") || hasTool(apiOnly, "ops_decide") {
		t.Fatalf("unexpected tools for api-only providers: %v", apiOnly.ToolNames())
	}

	// Assign-capable only -> ops_providers + ops_assign, no ops_decide.
	assignOnly := makeSrv("version: 1\nproviders:\n  - name: chat-only\n    kind: llm\n    protocol: openai-compat\n    base_url: https://chat.example.com/v1\n    capabilities: [chat]\n    models:\n      - id: chat-1\n")
	if !hasTool(assignOnly, "ops_providers") || !hasTool(assignOnly, "ops_assign") || hasTool(assignOnly, "ops_decide") {
		t.Fatalf("unexpected tools for assign-only providers: %v", assignOnly.ToolNames())
	}

	// Disabled decide provider does not expose ops_decide.
	disabledDecide := makeSrv("version: 1\nproviders:\n  - name: off-decide\n    enabled: false\n    kind: decision\n    protocol: openai-compat\n    base_url: https://d.example.com/v1\n    capabilities: [decide]\n    models:\n      - id: judge-1\n")
	if hasTool(disabledDecide, "ops_providers") || hasTool(disabledDecide, "ops_assign") || hasTool(disabledDecide, "ops_decide") {
		t.Fatalf("disabled providers should not register provider tools: %v", disabledDecide.ToolNames())
	}
}
