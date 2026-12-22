package approvals

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	pk "github.com/hive-controls/ops-kit/internal/approvals/passkeytest"
	"github.com/hive-controls/ops-kit/internal/atomicfile"
)

func writeTrustFile(t *testing.T, dataDir, body string) {
	t.Helper()
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(TrustPath(dataDir), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestTrustMissingIsAbsent(t *testing.T) {
	dir := t.TempDir()
	tr, err := LoadTrust(dir)
	if err != nil || tr.Present {
		t.Fatalf("missing file: %+v, %v", tr, err)
	}
	if st, _ := StateOf(tr, err); st != StateAbsent {
		t.Fatalf("state = %s, want absent", st)
	}
}

// credentialJSON is c as one entry of the trust file's credentials list.
func credentialJSON(t *testing.T, c Credential) string {
	t.Helper()
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The state is armed only with every part in place: a trust file that loads, is on, lists a rule and names a
// passkey this opskit can check an answer against. Each part missing gives present-inert with its own reason, and
// no trust file gives absent. Every row is the shipped StateOf: there is no other state function.
func TestStateArmedOnlyWithEveryPart(t *testing.T) {
	phone := credentialJSON(t, credentialFor(pk.New(cockpitapi.ApprovalAlgES256), "phone"))
	revoked := credentialFor(pk.New(cockpitapi.ApprovalAlgES256), "old phone")
	revoked.RevokedAt = "2026-12-01T00:00:00Z"
	wrongAlg := credentialFor(pk.New(cockpitapi.ApprovalAlgES256), "phone")
	wrongAlg.Alg = cockpitapi.ApprovalAlgEdDSA
	noKey := credentialFor(pk.New(cockpitapi.ApprovalAlgES256), "phone")
	noKey.PublicKeySPKI = ""
	for _, c := range []struct {
		name, body string // body "" writes no trust file
		want       State
		why        string
	}{
		{"no trust file", "", StateAbsent, "no trust file"},
		{"a trust file that does not parse", `{"version":1,`, StatePresentInert, "cannot be used"},
		{"off", `{"version":1,"rules":["git-force-push"],"credentials":[` + phone + `]}`, StatePresentInert, "off"},
		{"on, no rule listed", `{"version":1,"enabled":true,"credentials":[` + phone + `]}`, StatePresentInert, "no rule is listed"},
		{"on, a rule, no phone", `{"version":1,"enabled":true,"rules":["git-force-push"]}`, StatePresentInert, "no phone is enrolled"},
		{"on, a rule, the phone revoked", `{"version":1,"enabled":true,"rules":["git-force-push"],"credentials":[` + credentialJSON(t, revoked) + `]}`, StatePresentInert, "no phone is enrolled"},
		{"on, a rule, the phone twice", `{"version":1,"enabled":true,"rules":["git-force-push"],"credentials":[` + phone + `,` + phone + `]}`, StatePresentInert, "no phone is enrolled"},
		{"on, a rule, a phone without a key", `{"version":1,"enabled":true,"rules":["git-force-push"],"credentials":[` + credentialJSON(t, noKey) + `]}`, StatePresentInert, "no enrolled phone has a key this opskit can check"},
		{"on, a rule, a phone whose key is not its algorithm's", `{"version":1,"enabled":true,"rules":["git-force-push"],"credentials":[` + credentialJSON(t, wrongAlg) + `]}`, StatePresentInert, "no enrolled phone has a key this opskit can check"},
		{"on, a rule, an id and an algorithm only", `{"version":1,"enabled":true,"rules":["git-force-push"],"credentials":[{"id":"eA","alg":-7}]}`, StatePresentInert, "no enrolled phone has a key this opskit can check"},
		{"on, a rule, a phone", `{"version":1,"enabled":true,"rules":["git-force-push"],"credentials":[` + phone + `]}`, StateArmed, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			if c.body != "" {
				writeTrustFile(t, dir, c.body)
			}
			tr, err := LoadTrust(dir)
			st, why := StateOf(tr, err)
			if st != c.want || (c.why == "" && why != "") || !strings.Contains(why, c.why) {
				t.Fatalf("%s (%s), want %s with %q", st, why, c.want, c.why)
			}
		})
	}
}

func TestStateReasons(t *testing.T) {
	cases := map[string]string{
		`{"version":1}`:                "off",
		`{"version":1,"enabled":true}`: "no rule",
		`{"version":1,"enabled":true,"rules":["git-force-push"]}`:                                                       "no phone",
		`{"version":1,"enabled":true,"rules":["git-force-push"],"credentials":[{"revoked_at":"2026-12-01T00:00:00Z"}]}`: "no phone",
	}
	for body, want := range cases {
		dir := t.TempDir()
		writeTrustFile(t, dir, body)
		tr, err := LoadTrust(dir)
		st, why := StateOf(tr, err)
		if err != nil || st != StatePresentInert || !strings.Contains(why, want) {
			t.Errorf("%s: %s (%s) %v, want present-inert with %q", body, st, why, err, want)
		}
	}
}

// A rule on the never list, or any rule a phone may not approve, makes the whole file refused: nothing is used.
func TestTrustNeverListCannotBeListed(t *testing.T) {
	never := append(NeverRules(), "secret-file-access", "override-tamper", "git-gate-pre-commit", "rtk-compaction", "no-such-rule")
	for _, r := range never {
		dir := t.TempDir()
		writeTrustFile(t, dir, `{"version":1,"enabled":true,"rules":["git-force-push",`+mustJSON(r)+`],"credentials":[{}]}`)
		tr, err := LoadTrust(dir)
		if err == nil {
			t.Errorf("%s: the trust file was accepted", r)
			continue
		}
		if st, _ := StateOf(tr, err); st != StatePresentInert {
			t.Errorf("%s: state %s, want present-inert", r, st)
		}
		if werr := ValidateRules([]string{r}); werr == nil {
			t.Errorf("%s: ValidateRules accepted it", r)
		}
		if _, werr := WriteTrust(t.TempDir(), TrustEdit{Enabled: true, Rules: []string{r}}, "", time.Now()); werr == nil {
			t.Errorf("%s: WriteTrust wrote it", r)
		}
	}
	for _, r := range NeverRules() {
		if never, _ := OnNeverList(r); !never {
			t.Errorf("%s is not on the never list", r)
		}
	}
	for _, r := range []string{"secret-file-access", "override-tamper", "analysis-budget", "unparsed-shell", "indirect-shell-exec", "pipe-to-shell"} {
		if never, _ := OnNeverList(r); !never {
			t.Errorf("%s must be on the never list", r)
		}
	}
	for _, r := range PhoneRules() {
		if never, why := OnNeverList(r); never {
			t.Errorf("%s may be listed but is on the never list (%s)", r, why)
		}
	}
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestTrustRefusesBadFiles(t *testing.T) {
	for _, body := range []string{
		``, `[]`, `{"version":"1"}`, `{}`, `{"version":0}`, `{"version":2,"enabled":true}`,
		`{"version":1,"enabled":"yes"}`, `{"version":1,"rules":"git-force-push"}`,
		`{"version":1,"request_ttl_seconds":30}`, `{"version":1,"request_ttl_seconds":901}`,
		`{"version":1,"token_ttl_seconds":301}`, `{"version":1,"max_requests_per_hour":11}`,
		`{"version":1,"max_requests_per_hour":0}`, `{"version":1,"credentials":{}}`, `{"version":1.5}`,
	} {
		dir := t.TempDir()
		writeTrustFile(t, dir, body)
		if _, err := LoadTrust(dir); err == nil {
			t.Errorf("%q was accepted", body)
		}
	}
}

// A rewrite keeps every key it does not know, never lowers the version, and is a compare-and-swap.
func TestWriteTrustKeepsUnknownKeysAndCAS(t *testing.T) {
	dir := t.TempDir()
	writeTrustFile(t, dir, `{"version":1,"enabled":false,"future_key":{"a":[1,2]},"credentials":[{"id":"k"}],"rp_id":"cockpit.example.invalid"}`)
	cur, err := LoadTrust(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	got, err := WriteTrust(dir, TrustEdit{Enabled: true, Rules: []string{"git-protected-push", "git-force-push", "git-force-push"}}, cur.SHA256, now)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Enabled || strings.Join(got.Rules, ",") != "git-force-push,git-protected-push" || got.Version != 1 {
		t.Fatalf("after write: %+v", got)
	}
	for _, k := range []string{"future_key", "credentials", "rp_id"} {
		if _, ok := got.Raw[k]; !ok {
			t.Errorf("the key %s was dropped", k)
		}
	}
	if string(got.Raw["future_key"]) != `{"a":[1,2]}` && !strings.Contains(string(got.Raw["future_key"]), `"a"`) {
		t.Errorf("future_key changed: %s", got.Raw["future_key"])
	}
	if runtime.GOOS != "windows" {
		if info, _ := os.Stat(TrustPath(dir)); info.Mode().Perm() != 0o600 {
			t.Errorf("mode %v, want 0600", info.Mode().Perm())
		}
	}
	// The old snapshot no longer matches: the write is refused and the file is unchanged.
	before, _ := os.ReadFile(TrustPath(dir))
	if _, err := WriteTrust(dir, TrustEdit{Enabled: false}, cur.SHA256, now); !errors.Is(err, atomicfile.ErrConcurrentModification) || strings.Contains(err.Error(), dir) {
		t.Fatalf("stale snapshot: %v, want a concurrent-modification error naming the file by name only", err)
	}
	// A file that did not exist when read ("" expected) but exists now is refused too.
	if _, err := WriteTrust(dir, TrustEdit{Enabled: false}, "", now); !errors.Is(err, atomicfile.ErrConcurrentModification) {
		t.Fatalf("file appeared: %v, want a concurrent-modification error", err)
	}
	after, _ := os.ReadFile(TrustPath(dir))
	if string(before) != string(after) {
		t.Fatal("a refused write changed the file")
	}
}

// A file of a newer version is not used and is never rewritten (which would lower its version).
func TestWriteTrustNeverLowersVersion(t *testing.T) {
	dir := t.TempDir()
	body := `{"version":2,"enabled":true,"rules":["git-force-push"]}`
	writeTrustFile(t, dir, body)
	tr, err := LoadTrust(dir)
	if err == nil {
		t.Fatal("a version 2 file was used")
	}
	if _, err := WriteTrust(dir, TrustEdit{Enabled: true}, tr.SHA256, time.Now()); err == nil {
		t.Fatal("a version 2 file was rewritten")
	}
	if got, _ := os.ReadFile(TrustPath(dir)); string(got) != body {
		t.Fatalf("file changed: %s", got)
	}
}

func TestTrustRefusesSymlinks(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(t.TempDir(), "elsewhere.json")
	if err := os.WriteFile(real, []byte(`{"version":1,"enabled":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, TrustPath(dir)); err != nil {
		t.Skipf("cannot make a symbolic link here: %v", err)
	}
	tr, err := LoadTrust(dir)
	if err == nil {
		t.Fatal("a trust file behind a symbolic link was used")
	}
	if st, _ := StateOf(tr, err); st != StatePresentInert {
		t.Fatalf("state %s, want present-inert", st)
	}
	if _, err := WriteTrust(dir, TrustEdit{Enabled: true}, "", time.Now()); err == nil {
		t.Fatal("WriteTrust wrote through a symbolic link")
	}
}
