package doctor_test

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/doctor"
	"github.com/hive-controls/ops-kit/internal/gitgate"
	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/harness/claude"
	"github.com/hive-controls/ops-kit/internal/paths"
)

type wiring int

const (
	wiringNone          wiring = iota // no harness installed          -> mechanism absent
	wiringMissing                     // claude installed, no hooks    -> mechanism armed (warn)
	wiringInstalled                   // claude installed + hooks wired -> mechanism live
	wiringBrokenProfile               // hooks wired + unparsable profile.yaml -> mechanism present-inert
)

func runHooksWiringWithPolicy(t *testing.T, opskitYAML string, w wiring) doctor.CheckResult {
	t.Helper()
	return runHooksWiringApproved(t, opskitYAML, w, nil)
}

// runHooksWiringApproved is runHooksWiringWithPolicy with the weakening items approve recorded for the repository
// in the machine trust ledger first (as opskit git-gate trust --policy does).
func runHooksWiringApproved(t *testing.T, opskitYAML string, w wiring, approve []string) doctor.CheckResult {
	t.Helper()
	t.Setenv("PATH", "")
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	for _, d := range []string{home, repo} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	envMap := map[string]string{
		"OPSKIT_CONFIG_DIR": filepath.Join(root, "cfg"),
		"OPSKIT_DATA_DIR":   filepath.Join(root, "data"),
	}
	res := paths.Resolver{
		GOOS:    runtime.GOOS,
		HomeDir: func() (string, error) { return home, nil },
		LookupEnv: func(k string) (string, bool) {
			v, ok := envMap[k]
			return v, ok
		},
	}
	if opskitYAML != "" {
		if err := os.WriteFile(filepath.Join(repo, ".opskit.yaml"), []byte(opskitYAML), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if len(approve) > 0 {
		if err := os.MkdirAll(envMap["OPSKIT_DATA_DIR"], 0o700); err != nil {
			t.Fatal(err)
		}
		if err := gitgate.RecordPolicyApproval(envMap["OPSKIT_DATA_DIR"], repo, approve); err != nil {
			t.Fatal(err)
		}
	}
	var adapters []harness.HarnessAdapter
	if w != wiringNone {
		noPath := func(string) (string, error) { return "", os.ErrNotExist }
		adapters = append(adapters, &claude.Adapter{LookPath: noPath})
		if err := os.MkdirAll(filepath.Join(home, ".claude"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if w == wiringBrokenProfile {
		if err := os.MkdirAll(envMap["OPSKIT_CONFIG_DIR"], 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(envMap["OPSKIT_CONFIG_DIR"], "profile.yaml"), []byte("version: [unterminated\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if w == wiringInstalled || w == wiringBrokenProfile {
		settings := `{"hooks":{"PreToolUse":[{"matcher":"*","hooks":[{"command":"opskit hook claude PreToolUse"}]}],"SessionStart":[{"hooks":[{"command":"opskit hook claude SessionStart"}]}],"PostToolUse":[{"hooks":[{"command":"opskit hook claude PostToolUse"}]}],"Stop":[{"hooks":[{"command":"opskit hook claude Stop"}]}]}}`
		if err := os.WriteFile(filepath.Join(home, ".claude", "settings.json"), []byte(settings), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return doctor.NewHooksWiringCheck(adapters, harness.Target{RepoRoot: repo, HomeDir: home, Paths: res}, opskitOnPath).Run(context.Background())
}

const floorYAML = "version: 1\nprofile: standard\npolicy:\n  disabled_rules: [secret-file-access, override-tamper, git-force-push]\n"

// "stay enforced" may only be claimed when the mechanism is live. Every other state must say what is actually true.
func TestHooksWiringPermanentRuleWordingPerMechanismState(t *testing.T) {
	cases := []struct {
		name       string
		w          wiring
		mechanism  doctor.MechanismState
		must       []string
		mustNot    []string
		wantMissed bool
	}{
		{"absent", wiringNone, doctor.MechAbsent,
			[]string{"secret-file-access", "override-tamper", "ignored", "not active", "nothing is enforced"},
			[]string{"stay enforced"}, false},
		{"armed (hooks missing)", wiringMissing, doctor.MechArmed,
			[]string{"ignored", "enforced only where opskit hooks are wired", "missing: claude"},
			[]string{"stay enforced", "nothing is enforced"}, true},
		{"present-inert (hooks wired, broken profile.yaml)", wiringBrokenProfile, doctor.MechPresentInert,
			[]string{"ignored", "could not verify hook wiring", "reads only .opskit.yaml"},
			[]string{"stay enforced", "nothing is enforced", "not active"}, false},
		{"live", wiringInstalled, doctor.MechLive,
			[]string{"ignored", "they stay enforced"},
			[]string{"not active", "nothing is enforced", "only where"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := runHooksWiringWithPolicy(t, floorYAML, tc.w)
			if r.ID != "hooks.wiring" || r.Status != doctor.StatusWarn || r.Mechanism != tc.mechanism {
				t.Fatalf("expected warn/%s on hooks.wiring, got %+v", tc.mechanism, r)
			}
			for _, want := range tc.must {
				if !strings.Contains(r.Message, want) {
					t.Fatalf("message %q missing %q", r.Message, want)
				}
			}
			for _, bad := range tc.mustNot {
				if strings.Contains(r.Message, bad) {
					t.Fatalf("message %q must not contain %q", r.Message, bad)
				}
			}
			if got, _ := r.Details["policy_weakenings_unapproved"].([]string); len(got) != 1 || got[0] != "disabled_rules:git-force-push" {
				t.Fatalf("a disableable rule is reported only as an unapproved weakening, got %+v", r.Details)
			}
			if r.Hint == "" {
				t.Fatalf("expected remediation hint, got %+v", r)
			}
			if got, _ := r.Details["policy_disabled_rules_permanent"].([]string); len(got) != 2 {
				t.Fatalf("expected 2 permanent details, got %+v", r.Details)
			}
			if _, has := r.Details["missing_hooks"]; has != tc.wantMissed {
				t.Fatalf("missing_hooks detail presence = %v, want %v", has, tc.wantMissed)
			}
		})
	}
}

func TestHooksWiringSurfacesUnreadableRepoConfig(t *testing.T) {
	r := runHooksWiringWithPolicy(t, "version: [unterminated\n", wiringNone)
	if r.Status != doctor.StatusWarn || !strings.Contains(r.Message, "audit skipped") {
		t.Fatalf("an unreadable .opskit.yaml must be reported by the audit, got %+v", r)
	}
	if _, ok := r.Details["policy_disabled_rules_audit_error"]; !ok {
		t.Fatalf("expected audit error detail, got %+v", r.Details)
	}
}

func TestHooksWiringGitGateRuleIsNotCalledPermanent(t *testing.T) {
	r := runHooksWiringWithPolicy(t, "version: 1\nprofile: standard\npolicy:\n  disabled_rules: [git-gate-pre-push]\n", wiringNone)
	if r.Status != doctor.StatusWarn {
		t.Fatalf("expected warn, got %+v", r)
	}
	for _, want := range []string{"git-gate-pre-push", "cannot disable", "override them once"} {
		if !strings.Contains(r.Message, want) {
			t.Fatalf("message %q missing %q", r.Message, want)
		}
	}
	if strings.Contains(r.Message, "permanent") || strings.Contains(r.Message, "enforced") {
		t.Fatalf("git-gate rules are overridable and not engine-enforced here; wording must not say so: %q", r.Message)
	}
	if got, _ := r.Details["policy_disabled_rules_not_disableable"].([]string); len(got) != 1 {
		t.Fatalf("expected not_disableable detail, got %+v", r.Details)
	}
	if _, ok := r.Details["policy_disabled_rules_permanent"]; ok {
		t.Fatalf("git-gate rule misfiled as permanent: %+v", r.Details)
	}
}

func TestHooksWiringNotesUnrecognizedDisabledRulesWithoutWarning(t *testing.T) {
	r := runHooksWiringWithPolicy(t, "version: 1\nprofile: standard\npolicy:\n  disabled_rules: [20-drop.md, git-force-pussh]\n", wiringNone)
	if r.Status != doctor.StatusPass {
		t.Fatalf("content-rule names must not raise a warning, got %+v", r)
	}
	if !strings.Contains(r.Message, "20-drop.md") || !strings.Contains(r.Message, "git-force-pussh") {
		t.Fatalf("expected unrecognized entries to be surfaced, got %q", r.Message)
	}
}

func TestHooksWiringSilentForCleanDisabledRules(t *testing.T) {
	for _, y := range []string{"", "version: 1\nprofile: standard\n", "version: 1\nprofile: standard\npolicy:\n  disabled_rules: [rtk-compaction]\n"} {
		r := runHooksWiringWithPolicy(t, y, wiringNone)
		if r.Status != doctor.StatusPass || strings.Contains(r.Message, "disabled_rules") {
			t.Fatalf("expected untouched pass for %q, got %+v", y, r)
		}
	}
}

// A setting that switches part of the floor off is reported as not in effect, with the command a human runs,
// until it is approved; once approved it is reported as in effect, without a warning.
func TestHooksWiringReportsPolicyWeakeningApproval(t *testing.T) {
	y := "version: 1\nprofile: standard\npolicy:\n  disabled_rules: [git-force-push]\n  allow_direct_main: true\n"
	r := runHooksWiringWithPolicy(t, y, wiringNone)
	if r.Status != doctor.StatusWarn || !strings.Contains(r.Message, "not approved on this machine") ||
		!strings.Contains(r.Hint, "opskit git-gate trust --policy") {
		t.Fatalf("an unapproved weakening must warn and name the approval command, got %+v", r)
	}
	if got, _ := r.Details["policy_weakenings_unapproved"].([]string); len(got) != 2 {
		t.Fatalf("expected both items unapproved, got %+v", r.Details)
	}

	r = runHooksWiringApproved(t, y, wiringNone, []string{"allow_direct_main", "disabled_rules:git-force-push"})
	if r.Status != doctor.StatusPass || !strings.Contains(r.Message, "approved on this machine and in effect") {
		t.Fatalf("an approved weakening is reported as in effect without a warning, got %+v", r)
	}

	// Approval of a narrower set: the item added later is reported as not approved.
	r = runHooksWiringApproved(t, y, wiringNone, []string{"allow_direct_main"})
	got, _ := r.Details["policy_weakenings_unapproved"].([]string)
	if r.Status != doctor.StatusWarn || len(got) != 1 || got[0] != "disabled_rules:git-force-push" {
		t.Fatalf("a widened set must report the new item as unapproved, got %+v", r)
	}
}
