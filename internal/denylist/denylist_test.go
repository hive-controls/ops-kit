package denylist_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/denylist"
)

func findRepoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("could not locate go.mod")
		}
		dir = parent
	}
}

func TestRepoDenylistClean(t *testing.T) {
	root := findRepoRoot(t)
	findings, err := denylist.ScanDir(root, denylist.Options{StrictCredentials: true})
	if err != nil {
		t.Fatalf("ScanDir: %v", err)
	}
	if len(findings) > 0 {
		for _, f := range findings {
			t.Errorf("denylist hit: %s:%d [%s]: %s", f.File, f.Line, f.Scrub, f.Message)
		}
		t.Fatalf("repository has %d denylist finding(s)", len(findings))
	}
}

func TestDenylistNegativeControls(t *testing.T) {
	dir := t.TempDir()

	fakePAT := "github_pat_" + strings.Repeat("Ab12", 7)
	fakeSTS := "ASIA" + "IOSFODNN7EXAMPLE"
	fakeSK := "sk-" + "proj-" + strings.Repeat("Xy92", 6)
	fakePEM := "-----BEGIN " + "OPENSSH PRIVATE KEY" + "-----"
	fakeHome := "/" + "Users" + "/alice"
	fakeWinFwd := "C:/" + "Users" + "/alice"
	fakeCGNAT := "100." + "98.1.2"
	fakeEmail := "dev" + "@realcorp.io"
	fakeAssign := "API_TOKEN=" + "AbCdEfGh1234567890XyZ"
	fakeTrailer := "Co-Authored-By" + ": Claude"

	files := map[string]string{
		"pat.txt":      "token = " + fakePAT + "\n",
		"sts.txt":      "aws_session_key = " + fakeSTS + "\n",
		"sk.txt":       "key = " + fakeSK + "\n",
		"key.txt":      fakePEM + "\n",
		"path.txt":     "dir = " + fakeHome + "\n",
		"winfwd.txt":   "dir = " + fakeWinFwd + "\n",
		"ip.txt":       "host = " + fakeCGNAT + "\n",
		"email.txt":    "contact = " + fakeEmail + "\n",
		".env.example": fakeAssign + "\n",
		"commit.txt":   fakeTrailer + "\n",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}

	findings, err := denylist.ScanDir(dir, denylist.Options{})
	if err != nil {
		t.Fatalf("ScanDir: %v", err)
	}

	seen := map[string]bool{}
	seenFiles := map[string]bool{}
	for _, f := range findings {
		seen[f.Scrub] = true
		seenFiles[f.File] = true
		if strings.Contains(f.Message, fakePAT) || strings.Contains(f.Message, fakeSK) || strings.Contains(f.Message, "AbCdEfGh1234567890XyZ") {
			t.Fatalf("finding message leaked secret text: %+v", f)
		}
	}

	for _, s := range []string{"credential-prefix", "private-key", "home-path", "private-ipv4", "email", "credential-line", "ai-attribution"} {
		if !seen[s] {
			t.Errorf("negative control missed scrub %q (findings=%+v)", s, findings)
		}
	}
	for _, fname := range []string{"path.txt", "winfwd.txt", "sk.txt", "sts.txt"} {
		if !seenFiles[fname] {
			t.Errorf("expected finding in %s", fname)
		}
	}

	// Verify RFC placeholders and lowercase kebab-case sk-* identifiers do not false-positive.
	cleanDir := t.TempDir()
	cleanFile := "path = /" + "Users/example/repo\nemail = user" + "@example.com\nip = 198.51.100.10\nid = sk-some-long-lowercase-identifier\n"
	if err := os.WriteFile(filepath.Join(cleanDir, "safe.txt"), []byte(cleanFile), 0o600); err != nil {
		t.Fatalf("write safe.txt: %v", err)
	}
	// Git worktrees use a regular .git file pointing to the main repository path.
	worktreeGit := "gitdir: /" + "Users/alice/repo/.git/worktrees/wt1\n"
	if err := os.WriteFile(filepath.Join(cleanDir, ".git"), []byte(worktreeGit), 0o600); err != nil {
		t.Fatalf("write .git file: %v", err)
	}
	cleanFindings, err := denylist.ScanDir(cleanDir, denylist.Options{})
	if err != nil {
		t.Fatalf("ScanDir clean: %v", err)
	}
	if len(cleanFindings) != 0 {
		t.Fatalf("expected 0 findings for RFC placeholders / lowercase sk- slug, got %+v", cleanFindings)
	}
}

func TestDenylistSkipsVendorVenvBakAndDotEnvExceptExample(t *testing.T) {
	dir := t.TempDir()
	fakeLeak := "email = dev" + "@realcorp.io\n"
	skippedPaths := []string{
		filepath.Join(dir, ".venv", "lib.py"),
		filepath.Join(dir, "vendor", "pkg.go"),
		filepath.Join(dir, "config.json.bak-20261201"),
		filepath.Join(dir, ".env"),
		filepath.Join(dir, ".env.local"),
	}
	for _, p := range skippedPaths {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(fakeLeak), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// .env.example and regular source files MUST still be scanned.
	if err := os.WriteFile(filepath.Join(dir, ".env.example"), []byte("API_TOKEN="+"AbCdEfGh1234567890XyZ\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	findings, err := denylist.ScanDir(dir, denylist.Options{})
	if err != nil {
		t.Fatalf("ScanDir: %v", err)
	}
	if len(findings) != 1 || findings[0].File != ".env.example" {
		t.Fatalf("expected only .env.example finding, got %+v", findings)
	}
}

func TestScanBytesStrictCredentialsIgnoresSuppressionComment(t *testing.T) {
	// Concatenated dynamically so static repo denylist never triggers on this fixture.
	line := "token = " + "ghp_" + "1234567890abcdefghijABCDEFGHIJ123456 # export-denylist: ok\n"
	if got := denylist.ScanBytes("fixture.txt", []byte(line), false); len(got) != 0 {
		t.Fatalf("expected non-strict ScanBytes to honor suppression comment, got %+v", got)
	}
	strict := denylist.ScanBytes("fixture.txt", []byte(line), true)
	if len(strict) == 0 {
		t.Fatalf("expected strict ScanBytes to flag credential despite export-denylist comment")
	}
	if !strings.Contains(strict[0].Message, "export-denylist: ok does not suppress credential scrubs") {
		t.Fatalf("expected explanatory suppression note, got %q", strict[0].Message)
	}

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "leak.txt"), []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	strictDir, err := denylist.ScanDir(dir, denylist.Options{StrictCredentials: true})
	if err != nil {
		t.Fatalf("ScanDir StrictCredentials: %v", err)
	}
	if len(strictDir) == 0 || strictDir[0].Scrub != "credential-prefix" {
		t.Fatalf("expected ScanDir StrictCredentials finding, got %+v", strictDir)
	}
}

func TestInlineShellEnvAssignmentStopsAtWhitespace(t *testing.T) {
	safeLine := "EXAMPLE_API_KEY=dogfood-test-value bash scripts/very-long-test-runner-script-name.sh\n"
	if got := denylist.ScanBytes("scripts/test-dogfood.sh", []byte(safeLine), true); len(got) != 0 {
		t.Fatalf("expected inline shell test-value assignment not to scan trailing command args, got %+v", got)
	}
	leakLine := "EXAMPLE_API_KEY=" + "AbCdEfGh1234567890XyZ bash scripts/run.sh\n"
	if got := denylist.ScanBytes("scripts/test-dogfood.sh", []byte(leakLine), true); len(got) == 0 || got[0].Scrub != "credential-line" {
		t.Fatalf("expected real inline token to trigger credential-line, got %+v", got)
	}

	prefixLeak := "FOO=1 " + "API_TOKEN=" + "AbCdEfGh1234567890XyZ bash run.sh\n"
	if got := denylist.ScanBytes("scripts/run.sh", []byte(prefixLeak), true); len(got) == 0 || got[0].Scrub != "credential-line" {
		t.Fatalf("expected inline shell prefix assignment leak to trigger, got %+v", got)
	}

	escapedQuoteLeak := "API_TOKEN=" + `"x\"` + "AbCdEfGh1234567890XyZ" + `"` + "\n"
	if got := denylist.ScanBytes(".env.example", []byte(escapedQuoteLeak), true); len(got) == 0 || got[0].Scrub != "credential-line" {
		t.Fatalf("expected escaped quote inside double-quoted value leak to trigger, got %+v", got)
	}

	hashCommentSafe := "API_PASSWORD=<your-password> # " + "AbCdEfGh1234567890XyZ\n"
	if got := denylist.ScanBytes(".env.example", []byte(hashCommentSafe), true); len(got) != 0 {
		t.Fatalf("expected trailing inline # comment not to trigger placeholder assignment, got %+v", got)
	}

	hashInValueLeak := "API_PASSWORD=" + "pw#" + "AbCdEfGh1234567890XyZ\n"
	if got := denylist.ScanBytes(".env.example", []byte(hashInValueLeak), true); len(got) == 0 || got[0].Scrub != "credential-line" {
		t.Fatalf("expected unquoted value containing # without leading space to trigger, got %+v", got)
	}

	multiRunLeak := "API_TOKEN=" + `"ok ` + "AbCdEfGh1234567890XyZ" + `"` + "\n"
	if got := denylist.ScanBytes(".env.example", []byte(multiRunLeak), true); len(got) == 0 || got[0].Scrub != "credential-line" {
		t.Fatalf("expected second-run secret inside quotes to trigger, got %+v", got)
	}

	spacedAssignLeak := "API_KEY= " + "AbCdEfGh1234567890XyZ bash run.sh\n"
	if got := denylist.ScanBytes("scripts/run.sh", []byte(spacedAssignLeak), true); len(got) == 0 || got[0].Scrub != "credential-line" {
		t.Fatalf("expected spaced assignment leak to trigger, got %+v", got)
	}

	concatQuoteLeak := "API_KEY=" + `"px"` + "AbCdEfGh1234567890XyZ\n"
	if got := denylist.ScanBytes("scripts/run.sh", []byte(concatQuoteLeak), true); len(got) == 0 || got[0].Scrub != "credential-line" {
		t.Fatalf("expected adjacent quoted+unquoted secret to trigger, got %+v", got)
	}

	unclosedQuoteLeak := "API_KEY=" + `"px ` + "AbCdEfGh1234567890XyZ\n"
	if got := denylist.ScanBytes("scripts/run.sh", []byte(unclosedQuoteLeak), true); len(got) == 0 || got[0].Scrub != "credential-line" {
		t.Fatalf("expected unclosed-quote secret to trigger, got %+v", got)
	}

	jsonEmbeddedLeak := `{"cmd": "API_TOKEN=\"` + "AbCdEfGh1234567890XyZ" + `\""}` + "\n"
	if got := denylist.ScanBytes("config.json", []byte(jsonEmbeddedLeak), true); len(got) == 0 || got[0].Scrub != "credential-line" {
		t.Fatalf("expected JSON-embedded secret assignment to trigger, got %+v", got)
	}

	wrappedSingleLeak := `sh -c "AUTH_TOKEN='Bearer ` + "AbCdEfGh1234567890XyZ" + `' curl"` + "\n"
	if got := denylist.ScanBytes("scripts/run.sh", []byte(wrappedSingleLeak), true); len(got) == 0 || got[0].Scrub != "credential-line" {
		t.Fatalf("expected nested single-quoted multi-word secret to trigger, got %+v", got)
	}

	jsonMultiWordLeak := `{"cmd": "AUTH_TOKEN=\"Bearer ` + "AbCdEfGh1234567890XyZ" + `\""}` + "\n"
	if got := denylist.ScanBytes("config.json", []byte(jsonMultiWordLeak), true); len(got) == 0 || got[0].Scrub != "credential-line" {
		t.Fatalf("expected JSON escaped multi-word secret to trigger, got %+v", got)
	}

	backtickMultiWordLeak := "`AUTH_TOKEN=" + `"Bearer ` + "AbCdEfGh1234567890XyZ" + "\"`\n"
	if got := denylist.ScanBytes("README.md", []byte(backtickMultiWordLeak), true); len(got) == 0 || got[0].Scrub != "credential-line" {
		t.Fatalf("expected backtick multi-word secret to trigger, got %+v", got)
	}
}

func TestDenylistPlaceholdersAndIgnoreMatching(t *testing.T) {
	placeholderDoc := strings.Join([]string{
		"export MAC_DIR=\"/" + "Users/you/.config\"",
		"export LINUX_DIR=\"/" + "home/user/repo\"",
		"export WIN_DIR=\"C:\\" + "Users\\username\\work\"",
		"GH_TOKEN=" + "ghp_" + "xxxxxxxxxxxxxxx",
		"API_KEY=" + "sk-" + "ant-YOUR_KEY_HERE",
		"SERVICE_TOKEN=placeholder",
	}, "\n") + "\n"
	if got := denylist.ScanBytes(".claude/setup/macos.md", []byte(placeholderDoc), true); len(got) != 0 {
		t.Fatalf("expected template setup placeholders to stay clean, got %+v", got)
	}

	// Non-placeholder AWS STS doc example MUST still fail.
	realish := "aws_session = " + "ASIA" + "IOSFODNN7EXAMPLE\n"
	if got := denylist.ScanBytes("leak.txt", []byte(realish), true); len(got) == 0 || got[0].Scrub != "credential-prefix" {
		t.Fatalf("expected AWS STS example token to still trigger credential-prefix, got %+v", got)
	}

	patterns := []string{".claude/skills/offensive/references/**", "scripts/*.test.js", "docs/legacy/"}
	for _, match := range []string{
		".claude/skills/offensive/references/jwt.md",
		"./.claude/skills/offensive/references/nested/pem.txt",
		"scripts/api.test.js",
		"docs/legacy/old.md",
	} {
		if !denylist.MatchIgnorePath(match, patterns) {
			t.Errorf("expected MatchIgnorePath(%q) == true", match)
		}
	}
	for _, miss := range []string{
		".claude/skills/offensive/SKILL.md",
		"scripts/api.js",
		"src/app.go",
	} {
		if denylist.MatchIgnorePath(miss, patterns) {
			t.Errorf("expected MatchIgnorePath(%q) == false", miss)
		}
	}
	if denylist.MatchIgnorePath("src/app.go", []string{"*", "**", "**/*"}) {
		t.Fatal("catch-all patterns must never match in MatchIgnorePath")
	}

	trailer := []byte("feat: demo\n\nCo-Authored-" + "By: Gemini <noreply@example.invalid>\n")
	if got := denylist.ScanBytesWithOptions("COMMIT_EDITMSG", trailer, denylist.Options{StrictCredentials: true}); len(got) == 0 || got[0].Scrub != "ai-attribution" {
		t.Fatalf("expected ai-attribution finding when AllowAIAttribution=false, got %+v", got)
	}
	if got := denylist.ScanBytesWithOptions("COMMIT_EDITMSG", trailer, denylist.Options{StrictCredentials: true, AllowAIAttribution: true}); len(got) != 0 {
		t.Fatalf("expected AllowAIAttribution=true to suppress ai-attribution finding, got %+v", got)
	}
}

func TestAIAttributionAllowsOnlyMaintenanceBotCoAuthors(t *testing.T) {
	const key = "Co-authored-" + "by: "
	for line, blocked := range map[string]bool{
		"dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>":        false,
		"renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>":            false,
		"some-coder[bot] <1+some-coder[bot]@users.noreply.github.com>":               true,
		"Claude dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>": true,
		"dependabot[bot] <1+codex[bot]@users.noreply.github.com>":                    true,
		"dependabot[bot] <noreply@example.invalid>":                                  true,
	} {
		got := denylist.ScanBytesWithOptions("COMMIT_EDITMSG", []byte("chore: demo\n\n"+key+line+"\n"), denylist.Options{StrictCredentials: true})
		if (len(got) > 0) != blocked {
			t.Errorf("%q: findings %+v, want blocked=%v", line, got, blocked)
		}
	}
}

func TestCredentialNameSegmentationAndInterpolationGuards(t *testing.T) {
	fakeTok := "AbCdEfGh" + "1234567890XyZ"
	fakeAlphaTok := "AbCdEfGh" + "IjKlMnOpQrStU"

	// Non-credential names with overlapping substrings must NOT false-positive.
	safeLines := []string{
		`puts "#{n}: project_authorized=#{ProjectAuthorization.where(user_id: u.id).exists?}"`,
		`puts "#{n}: auth=#{ProjectAuthorization.where(user_id: u.id).exists?}"`,
		`puts "#{n}: auth=#{ProjectAuthorization.where(user_id: u.id).exists?}, ok=true"`,
		"project_authorized=" + fakeTok,
		"author=" + fakeTok,
		"AUTHOR_NAME=" + fakeTok,
		"bypass=" + fakeTok,
		"BYPASS_CACHE=" + fakeTok,
		"compass=" + fakeTok,
		"compassDir=" + fakeTok,
		"API_KEY=${MY_SERVICE_API_KEY}",
		"API_KEY=${MY_APP_OAUTH2_TOKEN_V3}",
		"API_KEY=$(vault read -field=key secret/app)",
		"API_KEY=#{ProjectAuthorization.where(active: true).first}",
		"API_KEY=#{ENV['MY_SUPER_LONG_SECRET_KEY_NAME']}",
	}
	for _, line := range safeLines {
		if got := denylist.ScanBytes("app/script.rb", []byte(line+"\n"), true); len(got) != 0 {
			t.Errorf("expected no findings for safe line %q, got %+v", line, got)
		}
	}

	// Compound and segmented credential names MUST still trigger on real-looking tokens.
	blockedCredLines := []string{
		"APIKEY=" + fakeTok,
		"clientSecret=" + fakeTok,
		"AUTH_TOKEN=" + fakeTok,
		"BASIC_AUTH=" + fakeTok,
		"DB_PASSWORD=" + fakeTok,
		"OAUTH2_CLIENT=" + fakeTok,
		"DB_PASS=" + fakeTok,
		"MY_DSN=" + fakeTok,
		"AWS_ACCESS=" + fakeTok,
		"PRIVATE_KEY=" + fakeTok,
		"SMTP_USERNAME=" + fakeTok,
		"userCredentials=" + fakeTok,
		// Interpolation negative controls: quoted literals or opaque secret tokens MUST still block!
		"API_KEY=" + "#{foo('" + fakeTok + "')}",
		"API_KEY=" + "#{" + "'" + fakeTok + "'" + "}",
		"API_KEY=" + "#{" + fakeTok + "}",
		"API_KEY=" + "#{" + fakeAlphaTok + "}",
		`puts "#{n}: ` + "API_KEY=" + `#{foo('` + fakeTok + `')}"`,
		"API_KEY=" + "${" + fakeTok + "}",
		"API_KEY=" + "${FOO:-" + fakeTok + "}",
		"API_KEY=" + "$(echo '" + fakeTok + "')",
		"API_KEY=" + "$(echo " + fakeTok + ")",
	}
	for _, line := range blockedCredLines {
		got := denylist.ScanBytes("app/script.rb", []byte(line+"\n"), true)
		if len(got) == 0 || got[0].Scrub != "credential-line" {
			t.Errorf("expected credential-line finding for %q, got %+v", line, got)
		}
	}

	// Known credential prefixes and PEM headers remain unconditional even inside interpolations or non-cred names.
	fakeGHP := "ghp_" + "1234567890abcdefghijABCDEFGHIJ123456"
	unconditionalLines := []struct {
		line  string
		scrub string
	}{
		{"author=" + fakeGHP, "credential-prefix"},
		{"API_KEY=" + "#{" + fakeGHP + "}", "credential-prefix"},
		{"author=-----BEGIN " + "OPENSSH PRIVATE KEY" + "-----", "private-key"},
	}
	for _, tc := range unconditionalLines {
		got := denylist.ScanBytes("app/script.rb", []byte(tc.line+"\n"), true)
		found := false
		for _, f := range got {
			if f.Scrub == tc.scrub {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("expected unconditional %q finding for %q, got %+v", tc.scrub, tc.line, got)
		}
	}
}

func TestExpandLocalSkillIgnorePatterns(t *testing.T) {
	prefixes := []string{".agents/skills/", ".claude/skills/", ".codex/skills/"}
	input := []string{
		".opskit/local-skills/foo/references/**",
		"./.opskit/local-skills/bar/",
		"refs/**",
		".opskit/local-rules/foo.md",
		".opskit/local-skills/../secret/**",
		"*",
	}

	got := denylist.ExpandLocalSkillIgnorePatterns(input, prefixes)
	want := []string{
		".opskit/local-skills/foo/references/**",
		"./.opskit/local-skills/bar/",
		"refs/**",
		".opskit/local-rules/foo.md",
		".opskit/local-skills/../secret/**",
		"*",
		".agents/skills/foo/references/**",
		".claude/skills/foo/references/**",
		".codex/skills/foo/references/**",
		".agents/skills/bar/**",
		".claude/skills/bar/**",
		".codex/skills/bar/**",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("ExpandLocalSkillIgnorePatterns() =\n  %v\nwant:\n  %v", got, want)
	}

	// Malformed or catch-all prefixes must never expand into catch-all patterns.
	badExpanded := denylist.ExpandLocalSkillIgnorePatterns(
		[]string{".opskit/local-skills/**"},
		[]string{"*", "**", "../escape/", "/abs/skills/", `win\skills\`},
	)
	if !slices.Equal(badExpanded, []string{".opskit/local-skills/**"}) {
		t.Fatalf("expected invalid/catch-all prefixes to be ignored, got %v", badExpanded)
	}

	// Verify MatchIgnorePath honors expanded patterns for projected skill copies.
	if !denylist.MatchIgnorePath(".claude/skills/foo/references/a.txt", got) {
		t.Fatal("expected projected skill reference to match expanded ignore pattern")
	}
	if denylist.MatchIgnorePath(".claude/skills/other/references/a.txt", got) {
		t.Fatal("unexpected match for unrelated skill path")
	}
}

func TestDenylistUUIDAndSubshellInterpolations(t *testing.T) {
	fakeTok := "AbCdEfGh" + "1234567890XyZ"
	fakeAlphaTok := "AbCdEfGh" + "IjKlMnOpQrStU"
	fakeSK := "sk-" + "proj-" + "1234567890abcdefghijklmnop"
	fakeHex32 := "a1b2c3d4" + "e5f6478990abcdef12345678"
	syntheticUUID := "11111111-2222-4333-8444-555555555555"
	syntheticUpperUUID := "A1B2C3D4-E5F6-4A7B-8C9D-0E1F2A3B4C5D"

	// Positive allow controls: canonical RFC 4122 UUIDs, safe ${VAR:-default}, and
	// dynamic secret-manager $(...) pipelines MUST produce 0 findings.
	allowLines := []string{
		`KEY_UUID="${APP_KEY_UUID:-` + syntheticUUID + `}"`,
		`KEY_UUID="` + syntheticUUID + `"`,
		`KEY_UUID="` + syntheticUpperUUID + `"`,
		`KEY_UUID="${APP_KEY_UUID:-}"`,
		`KEY_UUID="${APP_KEY_UUID:-dev}"`,
		`KEY_UUID="${APP_KEY_UUID:-$HOME/.config/app/token}"`,
		`KEY_UUID="${APP_KEY_UUID:-"$HOME/.config/app/token"}"`,
		`KEY_UUID="${APP_KEY_UUID:-/etc/app/v20/secret-id}"`,
		`KEY_UUID="${APP_KEY_UUID:-${FALLBACK_KEY_UUID}}"`,
		`KEY="$(SECRET_TOKEN="$(< "$HOME/.config/app/token")" bws secret get ` + syntheticUUID + ` --output json --color no 2>/dev/null | jq -er 'select(.key=="APP_API_KEY") | .value' 2>/dev/null | tr -d '\r')"`,
		`KEY="$(SECRET_TOKEN="$(< "$HOME/.config/app/token")" bws secret get ` + syntheticUUID + ` --output json --color no 2>/dev/null | jq -er 'select(.key=="APP_API_KEY") | .value' 2>/dev/null | tr -d '\r')" python3 -I -c 'import os; print(bool(os.environ.get("KEY")))'`,
		`API_KEY="$(op read "op://Vault/MyApp/api-key")"`,
		`API_KEY="$(cat --file="$HOME/.config/my-app/v20/token" | tr -d '\n')"`,
		`puts "#{n}: project_authorized=#{ProjectAuthorization.where(user_id: u.id).exists?}"`,
	}
	for _, line := range allowLines {
		if got := denylist.ScanBytes("scripts/fetch-secret.sh", []byte(line+"\n"), true); len(got) != 0 {
			t.Errorf("expected 0 findings for safe line %q, got %+v", line, got)
		}
	}

	// Safe ${VAR:-<uuid>} interpolation must also be allowed in .env.example.
	envExampleUUID := `KEY_UUID="${APP_KEY_UUID:-` + syntheticUUID + `}"` + "\n"
	if got := denylist.ScanBytes(".env.example", []byte(envExampleUUID), true); len(got) != 0 {
		t.Errorf("expected 0 findings for .env.example UUID interpolation, got %+v", got)
	}

	// Negative controls: hardcoded secrets inside ${VAR:-...}, #{...}, $(...), or
	// nested subshells MUST stay blocked!
	blockCredLine := []string{
		`API_KEY="${APP_API_KEY:-` + fakeTok + `}"`,
		`API_KEY="${APP_API_KEY:-'` + fakeTok + `'}"`,
		`API_KEY="${APP_API_KEY:-"` + fakeTok + `"}"`,
		`API_KEY="${APP_API_KEY-` + fakeTok + `}"`,
		`API_KEY="${APP_API_KEY:=` + fakeTok + `}"`,
		`API_KEY="${APP_API_KEY:+` + fakeTok + `}"`,
		`API_KEY="${APP_API_KEY:-` + fakeAlphaTok + `}"`,
		`API_KEY=#{foo('` + fakeTok + `')}`,
		`API_KEY=#{'` + fakeTok + `'}`,
		`API_KEY=#{` + fakeTok + `}`,
		`KEY="$(echo '` + fakeTok + `')"`,
		`KEY="$(echo "` + fakeTok + `")"`,
		`KEY="$(printf '%s' ` + fakeTok + `)"`,
		`KEY="$(printf '%s' '` + fakeTok + `')"`,
		`KEY="$(SECRET_TOKEN="` + fakeTok + `" bws secret get ` + syntheticUUID + `)"`,
		`KEY="$(` + "`echo " + fakeTok + "`)" + `"`,
		`KEY="$(jq -er 'select(.key=="` + fakeTok + `") | .value')"`,
		`KEY="$(curl -s https://` + `user:secretpass` + `@api.example.com/v1/token)"`,
		`KEY="` + fakeHex32 + `"`,
		`API_KEY="prefix-` + syntheticUUID + `"`,
	}
	for _, line := range blockCredLine {
		got := denylist.ScanBytes("scripts/fetch-secret.sh", []byte(line+"\n"), true)
		hasCredLine := false
		for _, f := range got {
			if f.Scrub == "credential-line" {
				hasCredLine = true
				break
			}
		}
		if !hasCredLine {
			t.Errorf("expected credential-line finding for %q, got %+v", line, got)
		}
	}

	// Explicit provider credential prefixes MUST still block via credential-prefix.
	prefixBlocked := []string{
		`API_KEY="` + fakeSK + `"`,
		`API_KEY="${APP_API_KEY:-` + fakeSK + `}"`,
		`KEY="$(echo '` + fakeSK + `')"`,
	}
	for _, line := range prefixBlocked {
		got := denylist.ScanBytes("scripts/fetch-secret.sh", []byte(line+"\n"), true)
		hasPrefix := false
		for _, f := range got {
			if f.Scrub == "credential-prefix" {
				hasPrefix = true
				break
			}
		}
		if !hasPrefix {
			t.Errorf("expected credential-prefix finding for %q, got %+v", line, got)
		}
	}
}
