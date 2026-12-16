package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/hive-controls/ops-kit/internal/gitgate"
	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/paths"
)

// scanCommitsPayload is `data` of kind git-gate.scan-commits.
type scanCommitsPayload struct {
	Range      string                 `json:"range"`
	PublicRepo bool                   `json:"public_repo"`
	Terms      gitgate.TermsStatus    `json:"terms"`
	Commits    int                    `json:"commits"`
	Findings   []gitgate.RangeFinding `json:"findings"`
	Truncated  bool                   `json:"truncated,omitempty"`
}

// scanTextPayload is `data` of kind git-gate.scan-text.
type scanTextPayload struct {
	PublicRepo bool                   `json:"public_repo"`
	Terms      gitgate.TermsStatus    `json:"terms"`
	Findings   []gitgate.RangeFinding `json:"findings"`
}

// gateSetup resolves the repository and its scan options (terms fail closed). A non-zero
// code means the command has already reported the failure.
func gateSetup(env *envelopeRun, name, repoFlag string, public bool, stderr io.Writer) (string, gitgate.RangeOptions, gitgate.TermsStatus, int) {
	root := strings.TrimSpace(repoFlag)
	if root == "" {
		wd, err := os.Getwd()
		if err != nil {
			fmt.Fprintf(stderr, "opskit git-gate %s: %v\n", name, err)
			return "", gitgate.RangeOptions{}, gitgate.TermsStatus{}, 1
		}
		root = wd
		if found, ok := findRepoRoot(wd); ok {
			root = found
		}
	}
	ro, status, err := gitgate.RangeOptionsForRepo(paths.Default(), root, public, harness.RepoSkillLockPrefixes(defaultAdapters()))
	if err != nil {
		fmt.Fprintf(stderr, "opskit git-gate %s: %v\n", name, err)
		return "", ro, status, env.fail(1, errCodeGateRefused, err.Error(), "fix or unset the private terms file; the gate refuses rather than scanning without a list it was told to use")
	}
	if !status.Configured() {
		env.warn("private terms: not configured; only the universal scrubs ran")
	}
	return root, ro, status, 0
}

// runGitGateScanCommits is `opskit git-gate scan-commits --range A..B`: the same
// range scan pre-push runs, for CI and for a manual look.
func runGitGateScanCommits(args []string, stdout, stderr io.Writer) (code int) {
	env, stderr := beginEnvelope(args, kindGateCommits, stdout, stderr)
	defer env.finish(&code)
	fs := flag.NewFlagSet("git-gate scan-commits", flag.ContinueOnError)
	fs.SetOutput(stderr)
	repoFlag := fs.String("repo", "", "repository root (defaults to detected git repo root)")
	rangeFlag := fs.String("range", "", "revision range <base>..<head>, or one revision for everything reachable from it (required)")
	refFlag := fs.String("ref", "", "ref name being published (a branch or tag), scanned as a name")
	publicFlag := fs.Bool("public", false, "apply public_repo rules whatever .opskit.yaml says (CI sets this)")
	jsonOut := fs.Bool("json", false, "output JSON envelope")
	if err := fs.Parse(args); err != nil {
		return env.usage(err)
	}
	env.bind(*jsonOut)
	rng := strings.TrimSpace(*rangeFlag)
	if rng == "" || strings.HasPrefix(rng, "-") {
		fmt.Fprintln(stderr, "usage: opskit git-gate scan-commits --range <base>..<head> [--repo <path>] [--public] [--json]")
		return env.fail(2, errCodeUsage, "--range <base>..<head> is required", "pass the commits to scan, for example origin/main..HEAD")
	}
	repoRoot, ro, status, code := gateSetup(env, "scan-commits", *repoFlag, *publicFlag, stderr)
	if code != 0 {
		return code
	}
	tips, known, err := gitgate.ParseRange(rng)
	if err != nil {
		return env.fail(2, errCodeUsage, err.Error(), "use <base>..<head> or a single revision")
	}
	var refs []string
	if strings.TrimSpace(*refFlag) != "" {
		refs = []string{strings.TrimSpace(*refFlag)}
	}
	rep, err := gitgate.ScanRefs(repoRoot, refs, tips, known, ro)
	if err != nil {
		fmt.Fprintf(stderr, "opskit git-gate scan-commits: %v\n", err)
		return env.fail(1, errCodeGateRefused, err.Error(), "")
	}
	payload := scanCommitsPayload{Range: rng, PublicRepo: ro.PublicRepo, Terms: status, Commits: rep.Commits, Findings: nonNilFindings(rep.Findings), Truncated: rep.Truncated}
	env.payload(kindGateCommits, payload)
	if !*jsonOut {
		if !status.Configured() {
			fmt.Fprintln(stdout, "note: private terms not configured; only the universal scrubs ran")
		}
		for _, f := range rep.Findings {
			fmt.Fprintln(stdout, f.String())
		}
		fmt.Fprintf(stdout, "scan-commits: %d commit(s), %d finding(s), terms=%s\n", rep.Commits, len(rep.Findings), termsWord(status))
	}
	if len(rep.Findings) > 0 {
		return env.fail(1, errCodeGateFindings, fmt.Sprintf("%d finding(s) in %d commit(s)", len(rep.Findings), rep.Commits), "findings name the commit, channel and place, never the matched value")
	}
	return 0
}

// runGitGateScanText is `opskit git-gate scan-text`: a pull request title and body (or any
// text) on stdin, scanned with the same terms and scrubs.
func runGitGateScanText(args []string, stdin io.Reader, stdout, stderr io.Writer) (code int) {
	env, stderr := beginEnvelope(args, kindGateText, stdout, stderr)
	defer env.finish(&code)
	fs := flag.NewFlagSet("git-gate scan-text", flag.ContinueOnError)
	fs.SetOutput(stderr)
	repoFlag := fs.String("repo", "", "repository root whose .opskit.yaml and terms apply (defaults to detected git repo root)")
	publicFlag := fs.Bool("public", false, "apply public_repo rules whatever .opskit.yaml says (CI sets this)")
	jsonOut := fs.Bool("json", false, "output JSON envelope")
	if err := fs.Parse(args); err != nil {
		return env.usage(err)
	}
	env.bind(*jsonOut)
	_, ro, status, code := gateSetup(env, "scan-text", *repoFlag, *publicFlag, stderr)
	if code != 0 {
		return code
	}
	raw, err := gitgate.ReadScanText(stdin)
	if err != nil {
		fmt.Fprintf(stderr, "opskit git-gate scan-text: %v\n", err)
		return env.fail(1, errCodeGateRefused, err.Error(), "")
	}
	findings := gitgate.ScanText(raw, ro)
	env.payload(kindGateText, scanTextPayload{PublicRepo: ro.PublicRepo, Terms: status, Findings: nonNilFindings(findings)})
	if !*jsonOut {
		for _, f := range findings {
			fmt.Fprintln(stdout, f.String())
		}
		fmt.Fprintf(stdout, "scan-text: %d finding(s), terms=%s\n", len(findings), termsWord(status))
	}
	if len(findings) > 0 {
		return env.fail(1, errCodeGateFindings, fmt.Sprintf("%d finding(s) in the text", len(findings)), "findings name the line and rule, never the matched value")
	}
	return 0
}

func nonNilFindings(f []gitgate.RangeFinding) []gitgate.RangeFinding {
	if f == nil {
		return []gitgate.RangeFinding{}
	}
	return f
}

func termsWord(s gitgate.TermsStatus) string {
	if !s.Configured() {
		return "none"
	}
	return fmt.Sprintf("%s(%d)", s.Source, s.Count)
}
