package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/budget"
	"github.com/hive-controls/ops-kit/internal/doctor"
)

func TestDoctorBudgetMCPToolsAndOversizedPackWarning(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	cfgDir := filepath.Join(tmp, "cfg")
	dataDir := filepath.Join(tmp, "data")
	repoDir := filepath.Join(tmp, "repo")
	packRuleDir := filepath.Join(cfgDir, "packs", "bloated-pack", "rules")
	for _, d := range []string{home, cfgDir, dataDir, repoDir, packRuleDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("OPSKIT_CONFIG_DIR", cfgDir)
	t.Setenv("OPSKIT_DATA_DIR", dataDir)

	if err := os.WriteFile(filepath.Join(repoDir, ".opskit.yaml"), []byte("version: 1\nprofile: standard\npacks:\n  - bloated-pack\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	bloatedText := strings.Repeat("word ", budget.MaxSinglePackRuleWarnTokens+100)
	if err := os.WriteFile(filepath.Join(packRuleDir, "huge.md"), []byte(bloatedText), 0o644); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	_ = run([]string{"doctor", "--repo", repoDir, "--json"}, &out, &errBuf)

	var rep doctor.Report
	if err := unmarshalEnvelopeData(out.Bytes(), &rep); err != nil {
		t.Fatalf("decode doctor JSON: %v\nstdout=%s\nstderr=%s", err, out.String(), errBuf.String())
	}

	byID := map[string]doctor.CheckResult{}
	for _, r := range rep.Checks {
		byID[r.ID] = r
	}

	mcpChk, ok := byID["budget.mcp_tools"]
	if !ok {
		t.Fatalf("missing budget.mcp_tools check in report")
	}
	if mcpChk.Status != doctor.StatusPass {
		t.Fatalf("expected budget.mcp_tools pass when standalone, got %+v", mcpChk)
	}

	packsChk, ok := byID["budget.packs"]
	if !ok {
		t.Fatalf("missing budget.packs check in report")
	}
	if packsChk.Status != doctor.StatusWarn || !strings.Contains(packsChk.Message, "bloated-pack") {
		t.Fatalf("expected budget.packs StatusWarn mentioning bloated-pack, got %+v", packsChk)
	}

	// Malformed profile.yaml must fail budget.packs and budget.mcp_tools loudly instead of being ignored.
	if err := os.WriteFile(filepath.Join(cfgDir, "profile.yaml"), []byte("version: 1\nbogus_unknown: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	_ = run([]string{"doctor", "--repo", repoDir, "--json"}, &out, &errBuf)
	var badRep doctor.Report
	if err := unmarshalEnvelopeData(out.Bytes(), &badRep); err != nil {
		t.Fatalf("decode malformed doctor JSON: %v\nstdout=%s\nstderr=%s", err, out.String(), errBuf.String())
	}
	badByID := map[string]doctor.CheckResult{}
	for _, r := range badRep.Checks {
		badByID[r.ID] = r
	}
	for _, id := range []string{"budget.packs", "budget.mcp_tools"} {
		if badByID[id].Status != doctor.StatusFail {
			t.Fatalf("expected %s StatusFail on malformed profile.yaml, got %+v", id, badByID[id])
		}
	}
}

func TestProfileEquipHelpStandaloneAndEnrollV6Warning(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	cfgDir := filepath.Join(tmp, "cfg")
	dataDir := filepath.Join(tmp, "data")
	repoDir := filepath.Join(tmp, "repo")
	for _, d := range []string{home, cfgDir, dataDir, filepath.Join(repoDir, ".claude")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("OPSKIT_CONFIG_DIR", cfgDir)
	t.Setenv("OPSKIT_DATA_DIR", dataDir)

	var out, errBuf bytes.Buffer
	if code := run([]string{"profile", "--help"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "usage: opskit profile") {
		t.Fatalf("profile --help failed: code=%d stdout=%q stderr=%q", code, out.String(), errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"equip", "--help"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "usage: opskit equip") {
		t.Fatalf("equip --help failed: code=%d stdout=%q stderr=%q", code, out.String(), errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"equip", "check"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "standalone offline mode") {
		t.Fatalf("equip check standalone failed: code=%d stdout=%q stderr=%q", code, out.String(), errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"equip", "check", "--equip", filepath.Join(tmp, "missing.yaml")}, &out, &errBuf); code == 0 {
		t.Fatalf("equip check with explicit missing --equip should fail")
	}

	// A stray hook in .claude/settings.json makes enroll point at `opskit adopt`.
	if err := os.WriteFile(filepath.Join(repoDir, ".claude", "settings.json"), []byte(`{"hooks":{"PreToolUse":[{"hooks":[{"command":"bash \"$HOME/.claude/legacy/scripts/check-git-safety.sh\""}]}]}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"enroll", "--repo", repoDir}, &out, &errBuf); code != 0 {
		t.Fatalf("enroll failed: code=%d stdout=%q stderr=%q", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "opskit adopt --scope repo") || !strings.Contains(out.String(), "opskit adopt --apply --sync") {
		t.Fatalf("expected generic adopt notice and next steps in enroll output, got:\n%s", out.String())
	}
}

func TestDoctorDenylistPrivateRepoAdvisoryAndBakSkipped(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	cfgDir := filepath.Join(tmp, "cfg")
	dataDir := filepath.Join(tmp, "data")
	repoDir := filepath.Join(tmp, "repo")
	bakDir := filepath.Join(repoDir, ".bak")
	for _, d := range []string{home, cfgDir, dataDir, repoDir, bakDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("OPSKIT_CONFIG_DIR", cfgDir)
	t.Setenv("OPSKIT_DATA_DIR", dataDir)

	if err := os.WriteFile(filepath.Join(repoDir, ".opskit.yaml"), []byte("version: 1\nprofile: standard\npublic_repo: false\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// .bak/ should be skipped completely.
	if err := os.WriteFile(filepath.Join(bakDir, "old.txt"), []byte("host=10."+"1.2.3\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	_ = run([]string{"doctor", "--repo", repoDir, "--json"}, &out, &errBuf)
	var rep doctor.Report
	if err := unmarshalEnvelopeData(out.Bytes(), &rep); err != nil {
		t.Fatalf("decode doctor JSON: %v", err)
	}
	findDenylist := func(r doctor.Report) doctor.CheckResult {
		for _, c := range r.Checks {
			if c.ID == "denylist.repo" {
				return c
			}
		}
		t.Fatalf("missing denylist.repo check")
		return doctor.CheckResult{}
	}
	if chk := findDenylist(rep); chk.Status != doctor.StatusPass {
		t.Fatalf("expected .bak/ to be ignored and denylist.repo pass, got %+v", chk)
	}

	// Private IPv4 in private repo -> StatusWarn (advisory), not StatusFail.
	if err := os.WriteFile(filepath.Join(repoDir, "notes.md"), []byte("LAN host 192."+"168.1.50\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	_ = run([]string{"doctor", "--repo", repoDir, "--json"}, &out, &errBuf)
	if err := unmarshalEnvelopeData(out.Bytes(), &rep); err != nil {
		t.Fatalf("decode doctor JSON 2: %v", err)
	}
	if chk := findDenylist(rep); chk.Status != doctor.StatusWarn {
		t.Fatalf("expected private-repo private-ipv4 to be StatusWarn, got %+v", chk)
	}

	// Public repo with same private IPv4 -> hard StatusFail.
	if err := os.WriteFile(filepath.Join(repoDir, ".opskit.yaml"), []byte("version: 1\nprofile: standard\npublic_repo: true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	_ = run([]string{"doctor", "--repo", repoDir, "--json"}, &out, &errBuf)
	if err := unmarshalEnvelopeData(out.Bytes(), &rep); err != nil {
		t.Fatalf("decode doctor JSON 3: %v", err)
	}
	if chk := findDenylist(rep); chk.Status != doctor.StatusFail {
		t.Fatalf("expected public-repo private-ipv4 to be StatusFail, got %+v", chk)
	}

	// Parity with git-gate pre-commit: credential line with export-denylist: ok still hard-fails in doctor even in private_repo mode.
	_ = os.Remove(filepath.Join(repoDir, "notes.md"))
	if err := os.WriteFile(filepath.Join(repoDir, ".opskit.yaml"), []byte("version: 1\nprofile: standard\npublic_repo: false\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	suppressedCred := "token = " + "ghp_" + "1234567890abcdefghijABCDEFGHIJ123456 # export-denylist: ok\n"
	if err := os.WriteFile(filepath.Join(repoDir, "leak.txt"), []byte(suppressedCred), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	_ = run([]string{"doctor", "--repo", repoDir, "--json"}, &out, &errBuf)
	if err := unmarshalEnvelopeData(out.Bytes(), &rep); err != nil {
		t.Fatalf("decode doctor JSON 4: %v", err)
	}
	if chk := findDenylist(rep); chk.Status != doctor.StatusFail {
		t.Fatalf("expected doctor denylist.repo to hard-fail on suppressed credential (git-gate parity), got %+v", chk)
	}

	// Option B: in private repos, policy.denylist_ignore suppresses non-credential scrubs and downgrades
	// pre-existing credential hits on matched paths from StatusFail -> StatusWarn, while un-ignored leaks still fail.
	if err := os.Remove(filepath.Join(repoDir, "leak.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repoDir, "refs"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "refs", "ip.md"), []byte("LAN 10."+"1.2.3\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ignoreConfig := "version: 1\nprofile: standard\npublic_repo: false\npolicy:\n  denylist_ignore: [\"refs/**\"]\n"
	if err := os.WriteFile(filepath.Join(repoDir, ".opskit.yaml"), []byte(ignoreConfig), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	_ = run([]string{"doctor", "--repo", repoDir, "--json"}, &out, &errBuf)
	if err := unmarshalEnvelopeData(out.Bytes(), &rep); err != nil {
		t.Fatalf("decode doctor JSON 5: %v", err)
	}
	if chk := findDenylist(rep); chk.Status != doctor.StatusPass {
		t.Fatalf("expected suppressed non-credential finding on denylist_ignore path to pass, got %+v", chk)
	}

	pemRef := "-----BEGIN " + "OPENSSH PRIVATE KEY" + "-----\n"
	if err := os.WriteFile(filepath.Join(repoDir, "refs", "pentest.md"), []byte(pemRef), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	_ = run([]string{"doctor", "--repo", repoDir, "--json"}, &out, &errBuf)
	if err := unmarshalEnvelopeData(out.Bytes(), &rep); err != nil {
		t.Fatalf("decode doctor JSON 6: %v", err)
	}
	if chk := findDenylist(rep); chk.Status != doctor.StatusWarn || !strings.Contains(chk.Message, "acknowledged via policy.denylist_ignore") {
		t.Fatalf("expected ignored credential path to downgrade to StatusWarn, got %+v", chk)
	}
}

// TestDoctorDenylistScansTheGitRepository proves doctor's denylist.repo check is wired to the git
// listing of the repository it is pointed at: a clean repository passes, a planted finding fails
// it, and a tracked file deleted from the working tree is reported as not scanned, not failed (the
// false failed check a temporary file deleted mid-scan used to cause).
func TestDoctorDenylistScansTheGitRepository(t *testing.T) {
	tmp := t.TempDir()
	isolateEnv(t, tmp)
	repoDir := filepath.Join(tmp, "repo")
	scanFixtureRepo(t, repoDir)

	denylistCheck := func(step string) doctor.CheckResult {
		t.Helper()
		var out, errBuf bytes.Buffer
		_ = run([]string{"doctor", "--repo", repoDir, "--json"}, &out, &errBuf)
		var rep doctor.Report
		if err := unmarshalEnvelopeData(out.Bytes(), &rep); err != nil {
			t.Fatalf("%s: decode doctor JSON: %v\nstdout=%s\nstderr=%s", step, err, out.String(), errBuf.String())
		}
		for _, c := range rep.Checks {
			if c.ID == "denylist.repo" {
				return c
			}
		}
		t.Fatalf("%s: missing denylist.repo check", step)
		return doctor.CheckResult{}
	}

	if chk := denylistCheck("clean"); chk.Status != doctor.StatusPass || strings.Contains(chk.Message, "not scanned") {
		t.Fatalf("clean repository: want a plain pass, got %+v", chk)
	}

	planted := filepath.Join(repoDir, "notes.md")
	if err := os.WriteFile(planted, []byte("LAN host 192."+"168.1.50\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if chk := denylistCheck("planted"); chk.Status != doctor.StatusFail || !strings.Contains(chk.Message, "notes.md") {
		t.Fatalf("planted private address in an untracked file: want a fail naming notes.md, got %+v", chk)
	}
	if err := os.Remove(planted); err != nil {
		t.Fatal(err)
	}

	if err := os.Remove(filepath.Join(repoDir, "README.md")); err != nil {
		t.Fatal(err)
	}
	chk := denylistCheck("gone")
	if chk.Status != doctor.StatusPass || !strings.Contains(chk.Message, "1 listed file(s) no longer existed when read and were not scanned") {
		t.Fatalf("tracked file gone from the working tree: want a pass that says it was not scanned, got %+v", chk)
	}
	if gone, _ := chk.Details["gone_files"].([]any); len(gone) != 1 || gone[0] != "README.md" {
		t.Fatalf("details.gone_files = %#v, want [README.md]", chk.Details["gone_files"])
	}
	if _, ok := chk.Details["gone_count"]; ok {
		t.Fatalf("gone_count is only for a list that was cut: %+v", chk.Details)
	}

	// Many tracked files absent (a sparse checkout, a large uncommitted delete): the message keeps
	// the exact count, the list holds the first 20 in order, and gone_count carries the total.
	var names []string
	for i := range 25 {
		names = append(names, fmt.Sprintf("bulk-%02d.txt", i))
		if err := os.WriteFile(filepath.Join(repoDir, names[i]), []byte("x\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := exec.Command("git", append([]string{"-C", repoDir, "add"}, names...)...).CombinedOutput(); err != nil {
		t.Fatalf("git add: %v\n%s", err, out)
	}
	for _, n := range names {
		if err := os.Remove(filepath.Join(repoDir, n)); err != nil {
			t.Fatal(err)
		}
	}
	chk = denylistCheck("many gone")
	if chk.Status != doctor.StatusPass || !strings.Contains(chk.Message, "26 listed file(s) no longer existed") {
		t.Fatalf("26 tracked files gone: want a pass with the exact count, got %+v", chk)
	}
	listed, _ := chk.Details["gone_files"].([]any)
	var got []string
	for _, v := range listed {
		s, _ := v.(string)
		got = append(got, s)
	}
	want := append([]string{"README.md"}, names...)
	slices.Sort(want)
	if !slices.Equal(got, want[:20]) {
		t.Fatalf("details.gone_files = %q, want the first 20 in order %q", got, want[:20])
	}
	if n, _ := chk.Details["gone_count"].(float64); n != 26 {
		t.Fatalf("details.gone_count = %#v, want 26", chk.Details["gone_count"])
	}
}
