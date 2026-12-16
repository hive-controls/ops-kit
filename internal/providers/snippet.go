package providers

import (
	"fmt"
	"strings"

	"github.com/hive-controls/ops-kit/internal/formats"
)

// EnvVarForProvider returns the documented env var name for a provider without ever resolving secret values.
// Returns empty string when neither env_var nor secret_ref is declared (unauthenticated local providers).
func EnvVarForProvider(p formats.ProviderSpec) string {
	if v := strings.TrimSpace(p.EnvVar); v != "" {
		return v
	}
	if ref := strings.TrimSpace(p.SecretRef); strings.HasPrefix(ref, "env.") {
		return strings.TrimPrefix(ref, "env.")
	}
	return ""
}

// RenderSnippet returns a copy-paste client snippet referencing $ENV_VAR / secret_ref names only.
func RenderSnippet(p formats.ProviderSpec, modelID, client string) string {
	envVar := EnvVarForProvider(p)
	baseURL := strings.TrimRight(strings.TrimSpace(p.BaseURL), "/")
	if baseURL == "" {
		baseURL = "https://api.example.invalid/v1"
	}
	model := strings.TrimSpace(modelID)
	if model == "" && len(p.Models) > 0 {
		model = p.Models[0].ID
	}
	if model == "" {
		model = "model-id"
	}
	refNote := strings.TrimSpace(p.SecretRef)
	if refNote == "" && envVar != "" {
		refNote = "env." + envVar
	}
	if refNote == "" {
		refNote = "none (local/unauthenticated)"
	}

	switch strings.ToLower(strings.TrimSpace(client)) {
	case "", "curl":
		authLine := ""
		if envVar != "" {
			hdr := strings.TrimSpace(p.AuthHeader)
			switch {
			case hdr != "":
				authLine = fmt.Sprintf("  -H \"%s: $%s\" \\\n", hdr, envVar)
			case p.Protocol == "anthropic-messages":
				authLine = fmt.Sprintf("  -H \"x-api-key: $%s\" \\\n", envVar)
			case p.Protocol == "gemini-api":
				authLine = fmt.Sprintf("  -H \"x-goog-api-key: $%s\" \\\n", envVar)
			default:
				authLine = fmt.Sprintf("  -H \"Authorization: Bearer $%s\" \\\n", envVar)
			}
		}
		switch p.Protocol {
		case "anthropic-messages":
			return fmt.Sprintf("# Secret ref: %s\ncurl -sS %s/v1/messages \\\n%s  -H \"anthropic-version: 2023-06-01\" \\\n  -H \"content-type: application/json\" \\\n  -d '{\"model\":%q,\"max_tokens\":1024,\"messages\":[{\"role\":\"user\",\"content\":\"Hello\"}]}'",
				refNote, baseURL, authLine, model)
		case "gemini-api":
			return fmt.Sprintf("# Secret ref: %s\ncurl -sS %s/v1beta/models/%s:generateContent \\\n%s  -H \"content-type: application/json\" \\\n  -d '{\"contents\":[{\"parts\":[{\"text\":\"Hello\"}]}]}'",
				refNote, baseURL, model, authLine)
		default:
			return fmt.Sprintf("# Secret ref: %s\ncurl -sS %s/chat/completions \\\n%s  -H \"content-type: application/json\" \\\n  -d '{\"model\":%q,\"messages\":[{\"role\":\"user\",\"content\":\"Hello\"}]}'",
				refNote, baseURL, authLine, model)
		}
	case "opencode":
		if envVar == "" {
			return fmt.Sprintf("// Secret ref: %s\n{\n  \"provider\": {\n    %q: {\n      \"options\": {\n        \"baseURL\": %q\n      },\n      \"models\": { %q: {} }\n    }\n  }\n}",
				refNote, p.Name, baseURL, model)
		}
		return fmt.Sprintf("// Secret ref: %s\n{\n  \"provider\": {\n    %q: {\n      \"options\": {\n        \"baseURL\": %q,\n        \"apiKey\": \"{env:%s}\"\n      },\n      \"models\": { %q: {} }\n    }\n  }\n}",
			refNote, p.Name, baseURL, envVar, model)
	case "codex":
		tomlSeg := p.Name
		if strings.ContainsAny(p.Name, ". ") {
			tomlSeg = fmt.Sprintf("%q", p.Name)
		}
		envLine := ""
		if envVar != "" {
			envLine = fmt.Sprintf("\nenv_key = %q", envVar)
		}
		return fmt.Sprintf("# Secret ref: %s\n[model_providers.%s]\nname = %q\nbase_url = %q%s\nmodel = %q",
			refNote, tomlSeg, p.Name, baseURL, envLine, model)
	case "claude":
		tokenExpr := ""
		if envVar != "" {
			tokenExpr = fmt.Sprintf(" ANTHROPIC_AUTH_TOKEN=\"$%s\"", envVar)
		}
		return fmt.Sprintf("# Secret ref: %s\nANTHROPIC_BASE_URL=%q%s claude --model %q",
			refNote, baseURL, tokenExpr, model)
	case "sdk-python":
		keyExpr := "\"not-required\""
		if envVar != "" {
			keyExpr = fmt.Sprintf("os.environ[%q]", envVar)
		}
		return fmt.Sprintf("# Secret ref: %s\nimport os\nfrom openai import OpenAI\n\nclient = OpenAI(base_url=%q, api_key=%s)\nresp = client.chat.completions.create(model=%q, messages=[{\"role\": \"user\", \"content\": \"Hello\"}])",
			refNote, baseURL, keyExpr, model)
	case "sdk-ts":
		keyExpr := "\"not-required\""
		if envVar != "" {
			keyExpr = "process.env." + envVar
		}
		return fmt.Sprintf("// Secret ref: %s\nimport OpenAI from \"openai\";\n\nconst client = new OpenAI({ baseURL: %q, apiKey: %s });\nconst resp = await client.chat.completions.create({ model: %q, messages: [{ role: \"user\", content: \"Hello\" }] });",
			refNote, baseURL, keyExpr, model)
	default:
		return fmt.Sprintf("# Secret ref: %s\n# provider=%s protocol=%s base_url=%s env_var=%s model=%s",
			refNote, p.Name, p.Protocol, baseURL, envVar, model)
	}
}
