package redact

import (
	"strings"
	"testing"
)

func TestDLPScrubsURLAndTokens(t *testing.T) {
	ghTok := "ghp_" + "ExampleToken1234567890"
	stsKey := "ASIA" + "1234567890ABCDEF"
	slackTok := "xoxb-" + "1234567890-abcdef"
	jwt := "eyJ" + "hbGciOiJIUzI1NiJ9" + ".eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0" + ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"

	samples := []struct {
		in   string
		must string
	}{
		{"https://:secret123@example.invalid/repo", "https://[REDACTED]@example.invalid/repo"},
		{"postgres://dbuser:dbpass@db.example.invalid:5432/app", "postgres://[REDACTED]@db.example.invalid:5432/app"},
		{"redis://:redispass@cache.example.invalid:6379/0", "redis://[REDACTED]@cache.example.invalid:6379/0"},
		{"token=" + ghTok, "token=[REDACTED_TOKEN]"},
		{"aws=" + stsKey, "aws=[REDACTED_TOKEN]"},
		{"slack=" + slackTok, "slack=[REDACTED_TOKEN]"},
		{"auth=" + jwt, "auth=[REDACTED_JWT]"},
	}

	for _, tc := range samples {
		got := DLP(tc.in)
		if got != tc.must {
			t.Errorf("DLP(%q) = %q, want %q", tc.in, got, tc.must)
		}
		if strings.Contains(got, "secret123") || strings.Contains(got, "dbpass") || strings.Contains(got, ghTok) || strings.Contains(got, jwt) {
			t.Errorf("DLP leaked secret in %q", got)
		}
	}
}

func TestScanCredentials(t *testing.T) {
	stsKey := "ASIA" + "IOSFODNN7EXAMPLE"
	awsKey := "AKIA" + "IOSFODNN7EXAMPLE"
	skTok := "sk-" + "proj-" + strings.Repeat("Ab12", 6)
	jwt := "eyJ" + "hbGciOiJIUzI1NiJ9" + ".eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0" + ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"

	for _, tc := range []struct {
		line string
		want CredentialKind
	}{
		{"aws=" + stsKey, CredentialPrefix},
		{"aws=" + awsKey, CredentialPrefix},
		{"key=" + skTok, CredentialSKToken},
		{"auth=" + jwt, CredentialJWT},
		{"-----BEGIN " + "OPENSSH PRIVATE KEY" + "-----", CredentialPrivateKey},
	} {
		hits := ScanCredentials(tc.line)
		if len(hits) != 1 || hits[0].Kind != tc.want {
			t.Fatalf("ScanCredentials(%q) = %+v, want kind=%q", tc.line, hits, tc.want)
		}
	}

	if hits := ScanCredentials(`"id":"sk-some-long-lowercase-identifier"`); len(hits) != 0 {
		t.Fatalf("expected lowercase prose sk-* identifier to be ignored, got %+v", hits)
	}

	for _, sanitized := range []string{
		"token=" + "ghp_" + strings.Repeat("x", 24),
		"api_key=" + "sk-proj-" + strings.Repeat("0", 24),
		"redacted=" + "ghp_" + "REDACTED" + "token1234567890",
		"dummy=" + "AIza" + "DUMMY" + strings.Repeat("12", 15),
		"-----BEGIN " + "PRIVATE KEY" + "----- [REDACTED]",
	} {
		if hits := ScanCredentials(sanitized); len(hits) != 0 {
			t.Fatalf("expected sanitized placeholder %q to be ignored, got %+v", sanitized, hits)
		}
	}
}
