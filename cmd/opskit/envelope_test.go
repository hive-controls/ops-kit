package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/syncer"
	"github.com/hive-controls/ops-kit/internal/upgrade"
)

// TestMain lets a test re-exec the test binary as a stand-in `opskit` that prints
// a canned stdout, so the upgrade preview consumer can be tested through a real
// child process. With OPSKIT_TEST_PRINT_ENV=NAME it prints the value of NAME and
// exits, so an exec-env test can see what reached its child without running a
// tool from PATH.
func TestMain(m *testing.M) {
	if name := os.Getenv(testPrintEnvVar); name != "" {
		_, _ = os.Stdout.WriteString(os.Getenv(name))
		os.Exit(0)
	}
	if stub := os.Getenv("OPSKIT_TEST_STUB_STDOUT_FILE"); stub != "" {
		data, err := os.ReadFile(stub)
		if err != nil {
			os.Exit(3)
		}
		_, _ = os.Stdout.Write(data)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

type parsedEnvelope struct {
	Envelope int             `json:"envelope"`
	Kind     string          `json:"kind"`
	OK       bool            `json:"ok"`
	Data     json.RawMessage `json:"data"`
	Warnings []string        `json:"warnings"`
	Error    *envelopeError  `json:"error"`
}

// requireEnvelope validates stdout against the embedded schema and returns it.
func requireEnvelope(t *testing.T, name, stdout string) parsedEnvelope {
	t.Helper()
	if err := formats.ValidateCLIEnvelopeJSON([]byte(stdout)); err != nil {
		t.Fatalf("%s: stdout is not a valid envelope: %v\n%s", name, err, stdout)
	}
	var env parsedEnvelope
	if err := json.Unmarshal([]byte(stdout), &env); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return env
}

func surfaceKinds(fn string) []string {
	for _, s := range jsonSurfaces {
		if s.Func == fn {
			return s.Kinds
		}
	}
	return nil
}

// TestEnvelopeEverySurface runs every --json surface in the hermetic CLI mode
// (isolated HOME/config/data dirs), validates each document against
// schema/cli-envelope.schema.json, checks kind against the jsonSurfaces table, and
// pins `data` byte for byte against the payload each command printed before the
// envelope existed (testdata/envelope-golden).
//
// Two test-only switches regenerate goldens; neither is read outside tests, and
// the diff they produce must be reviewed like any other change:
//   - OPSKIT_UPDATE_ENVELOPE_GOLDEN=1 rewrites testdata/envelope-golden/*.json
//     (this test).
//   - OPSKIT_UPDATE_PARITY_GOLDEN=1 rewrites internal/mcp/testdata/parity-memory-bus.golden
//     (TestMCPMemoryAndBusToolOutputParity). That golden pins the MCP tool
//     output and must not change unless an MCP tool's output is meant to.
func TestEnvelopeEverySurface(t *testing.T) {
	goldenDir, err := filepath.Abs(filepath.Join("testdata", "envelope-golden"))
	if err != nil {
		t.Fatal(err)
	}
	declaredCodes := declaredErrorCodes(t) // reads source: before the fixture changes directory
	fx := newSurfaceFx(t)
	cases := append(surfaceCases(), fleetSurfaceCases(t)...)

	seenSuccess := map[string]bool{}
	seenFn := map[string]bool{}
	for _, c := range cases {
		code, out := c.run(fx)
		env := requireEnvelope(t, c.name, out)
		seenFn[c.fn] = true

		if code != c.code {
			t.Errorf("%s: exit %d, want %d\n%s", c.name, code, c.code, out)
		}
		if env.Envelope != 1 {
			t.Errorf("%s: envelope=%d", c.name, env.Envelope)
		}
		if env.Kind != c.kind {
			t.Errorf("%s: kind %q, want %q", c.name, env.Kind, c.kind)
		}
		if !contains(surfaceKinds(c.fn), env.Kind) {
			t.Errorf("%s: kind %q is not in the jsonSurfaces row for %s (%v)", c.name, env.Kind, c.fn, surfaceKinds(c.fn))
		}
		if env.OK != (code == 0) {
			t.Errorf("%s: ok=%v with exit %d", c.name, env.OK, code)
		}
		if env.Warnings == nil {
			t.Errorf("%s: warnings must be an array", c.name)
		}
		if code == 0 {
			seenSuccess[env.Kind] = true
			if env.Error != nil {
				t.Errorf("%s: ok envelope carries error %+v", c.name, env.Error)
			}
			if string(env.Data) == "null" {
				t.Errorf("%s: successful run has null data", c.name)
			}
		} else {
			if env.Error == nil || env.Error.Code == "" || env.Error.Message == "" {
				t.Errorf("%s: failed run must populate error{code,message,hint}: %+v", c.name, env.Error)
			} else if c.errCode != "" && env.Error.Code != c.errCode {
				t.Errorf("%s: error.code %q, want %q", c.name, env.Error.Code, c.errCode)
			} else if !declaredCodes[env.Error.Code] {
				t.Errorf("%s: error.code %q is not declared in envelope.go", c.name, env.Error.Code)
			}
			if c.failData && string(env.Data) == "null" {
				t.Errorf("%s: expected the partial payload in data on failure", c.name)
			}
			if !c.failData && string(env.Data) != "null" {
				t.Errorf("%s: expected null data, got %s", c.name, env.Data)
			}
		}

		if env.Kind == kindAdoptPlan {
			if err := formats.ValidateAdoptPlanJSON(env.Data); err != nil {
				t.Errorf("%s: adopt.plan data must satisfy adopt-plan.schema.json: %v", c.name, err)
			}
		}
		if c.golden && os.Getenv("OPSKIT_UPDATE_ENVELOPE_GOLDEN") == "1" {
			if err := os.WriteFile(filepath.Join(goldenDir, c.name+".json"), []byte(normalizeGolden(t, string(env.Data), fx.tmp, fx.home)+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if c.golden {
			want, err := os.ReadFile(filepath.Join(goldenDir, c.name+".json"))
			if err != nil {
				t.Fatalf("%s: missing golden: %v", c.name, err)
			}
			got := normalizeGolden(t, string(env.Data), fx.tmp, fx.home)
			if got != strings.TrimRight(string(want), "\r\n") {
				t.Errorf("%s: data differs from the pre-envelope payload\n got: %.600s\nwant: %.600s", c.name, got, want)
			}
		}
	}

	for _, s := range jsonSurfaces {
		if !seenFn[s.Func] {
			t.Errorf("surface %s has no case in surfaceCases", s.Func)
		}
	}
	// A kind needs a successful run, except where success needs a live daemon or
	// Cockpit that no hermetic test can provide.
	exempt := map[string]string{
		kindWaitResult:  "success needs a running daemon or a configured Cockpit",
		kindDoctorBoard: "covered by TestEnvelopeDoctorBoard",
	}
	for _, s := range jsonSurfaces {
		for _, k := range s.Kinds {
			if !seenSuccess[k] && exempt[k] == "" {
				t.Errorf("kind %s has no successful run in the surface table", k)
			}
		}
	}
}

func TestEnvelopeDoctorBoard(t *testing.T) {
	fx := newSurfaceFx(t)
	code, out := fx.cli("doctor", "--board", "--repo", fx.repo, "--json")
	env := requireEnvelope(t, "doctor-board", out)
	if env.Kind != kindDoctorBoard || env.OK != (code == 0) || string(env.Data) == "null" {
		t.Fatalf("unexpected board envelope (exit %d): %s", code, out)
	}
}

// surfaceInvokers runs one surface function by name, the way the table needs to
// for the failure test; dispatcher-routed surfaces use their command prefix.
func surfaceInvokers() map[string]func(args []string, out, errw io.Writer) int {
	cli := func(prefix ...string) func([]string, io.Writer, io.Writer) int {
		return func(args []string, out, errw io.Writer) int {
			return runWithStdin(append(append([]string{}, prefix...), args...), strings.NewReader(""), out, errw)
		}
	}
	human := func() ([]struct{}, error) { return nil, nil }
	_ = human
	return map[string]func([]string, io.Writer, io.Writer) int{
		"runAdopt":              cli("adopt"),
		"runBusSend":            cli("bus", "send"),
		"runBusGet":             cli("bus", "get"),
		"runBusInbox":           cli("bus", "inbox"),
		"runContext":            cli("context"),
		"runDaemonRun":          cli("daemon", "run"),
		"runDaemonInstall":      cli("daemon", "install"),
		"runDaemonUninstall":    cli("daemon", "uninstall"),
		"runDaemonRestart":      cli("daemon", "restart"),
		"runDaemonStatus":       cli("daemon", "status"),
		"runDocsLint":           cli("docs", "lint"),
		"runGitGateScanCommits": cli("git-gate", "scan-commits"),
		"runGitGateScanText":    cli("git-gate", "scan-text"),
		"runDocsLLMs":           cli("docs", "llms"),
		"runDocsScaffold":       cli("docs", "scaffold"),
		"runDocsCatchup":        cli("docs", "catchup"),
		"runDocsGraph":          cli("docs", "graph"),
		"runDocsScore":          cli("docs", "score"),
		"runDoctor":             cli("doctor"),
		"runFleetInit":          cli("fleet", "init"),
		"runFleetNodes":         cli("fleet", "nodes"),
		"runFleetStatus":        cli("fleet", "status"),
		"runFleetJoin":          cli("fleet", "join"),
		"runFleetUpdate":        cli("fleet", "update"),
		"runFleetTrust":         cli("fleet", "trust"),
		"runLocalAdd":           cli("local", "add"),
		"runOutboxList":         cli("outbox", "list"),
		"runOutboxRequeue":      cli("outbox", "requeue"),
		"runMemorySearch":       cli("memory", "search"),
		"runMemoryShow":         cli("memory", "show"),
		"runPackList":           cli("pack", "list"),
		"runPackShow":           cli("pack", "show"),
		"runProfile":            cli("profile", "show"),
		"runRoomList":           cli("room", "list"),
		"runRoomRead":           cli("room", "read"),
		"runRoomRequests":       cli("room", "requests"),
		"runSync":               cli("sync"),
		"runWait":               cli("wait"),
		"runHookTrustWithDeps": func(args []string, out, errw io.Writer) int {
			return runHookTrustWithDeps(args, paths.Default(), t0DataDir(), humanGate{isTTY: func() bool { return true }, ancestry: humanAncestryFn, answers: strings.NewReader("yes\n")}, out, errw)
		},
		"runOverrideWithDeps": func(args []string, out, errw io.Writer) int {
			return runOverrideWithDeps(args, humanGate{isTTY: func() bool { return true }, ancestry: humanAncestryFn, answers: strings.NewReader("yes\n")}, os.TempDir(), out, errw)
		},
		"runRoomOwnerWithDeps": func(args []string, out, errw io.Writer) int {
			return runRoomOwnerWithDeps(paths.Default(), append([]string{"pause"}, args...), out, errw, os.LookupEnv, nil,
				humanGate{isTTY: func() bool { return true }, ancestry: humanAncestryFn, answers: strings.NewReader("yes\n")}, time.Now, os.ReadFile)
		},
		"runUpgradeWithDeps": func(args []string, out, errw io.Writer) int {
			return runUpgradeWithDeps(args, strings.NewReader(""), out, errw, testUpgradeDeps(upgrade.CheckResult{}, upgrade.ApplyResult{}, nil, false))
		},
	}
}

func t0DataDir() string { return os.TempDir() }

// TestEnvelopeEverySurfaceFailsAsEnvelope: a rejected invocation (unknown flag)
// is reported on every surface as ok:false, error.code=usage, null data, exit 2,
// with the surface's default kind.
func TestEnvelopeEverySurfaceFailsAsEnvelope(t *testing.T) {
	newSurfaceFx(t)
	invokers := surfaceInvokers()
	for _, s := range jsonSurfaces {
		inv := invokers[s.Func]
		if inv == nil {
			t.Errorf("no failure invoker for surface %s", s.Func)
			continue
		}
		var out, errBuf bytes.Buffer
		code := inv([]string{"--json", "--no-such-flag"}, &out, &errBuf)
		env := requireEnvelope(t, s.Func, out.String())
		switch {
		case code != 2:
			t.Errorf("%s: exit %d, want 2", s.Func, code)
		case env.OK:
			t.Errorf("%s: ok must be false", s.Func)
		case env.Error == nil || env.Error.Code != "usage" || env.Error.Message == "":
			t.Errorf("%s: want usage error, got %+v", s.Func, env.Error)
		case string(env.Data) != "null":
			t.Errorf("%s: data must be null, got %s", s.Func, env.Data)
		case env.Kind != s.Kinds[0]:
			t.Errorf("%s: failure kind %q, want the surface default %q", s.Func, env.Kind, s.Kinds[0])
		}
		if !strings.Contains(errBuf.String(), "no-such-flag") {
			t.Errorf("%s: the human error must still reach stderr: %q", s.Func, errBuf.String())
		}
	}
}

// TestEnvelopeDerivedErrorFromStderr: a non-zero exit that only printed a human
// line to stderr still yields a populated error, and non-JSON runs are untouched.
func TestEnvelopeDerivedErrorFromStderr(t *testing.T) {
	fx := newSurfaceFx(t)
	var out, errBuf bytes.Buffer
	code := runWithStdin([]string{"sync", "--json", "--repo", filepath.Join(fx.tmp, "does-not-exist")}, strings.NewReader(""), &out, &errBuf)
	env := requireEnvelope(t, "sync-bad-repo", out.String())
	if code != 2 || env.OK || env.Error == nil || !strings.Contains(env.Error.Message, "invalid --repo") || env.Error.Code != "usage" {
		t.Fatalf("exit=%d env=%+v out=%s", code, env, out.String())
	}
	if !strings.Contains(errBuf.String(), "invalid --repo") {
		t.Fatalf("stderr must keep the human line: %q", errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = runWithStdin([]string{"sync", "--repo", filepath.Join(fx.tmp, "does-not-exist")}, strings.NewReader(""), &out, &errBuf)
	if code != 2 || out.Len() != 0 {
		t.Fatalf("human mode must not print an envelope: exit=%d stdout=%q", code, out.String())
	}
}

// TestEnvelopeHelperSemantics pins the helper's contract directly.
func TestEnvelopeHelperSemantics(t *testing.T) {
	run := func(args []string, body func(env *envelopeRun) int) (int, string, string) {
		var out, errBuf bytes.Buffer
		code := func() (code int) {
			env, stderr := beginEnvelope(args, "demo.run", &out, &errBuf)
			defer env.finish(&code)
			_ = stderr
			return body(env)
		}()
		return code, out.String(), errBuf.String()
	}

	code, out, _ := run([]string{"--json"}, func(env *envelopeRun) int {
		env.payload("demo.run", map[string]any{"version": 3, "html": "<b>&</b>"})
		env.warn("careful")
		return 0
	})
	env := requireEnvelope(t, "ok", out)
	if code != 0 || !env.OK || compactJSON(t, env.Data) != `{"html":"<b>&</b>","version":3}` || len(env.Warnings) != 1 {
		t.Fatalf("ok run: code=%d %s", code, out)
	}

	code, out, _ = run([]string{"--json"}, func(env *envelopeRun) int {
		env.payload("demo.run", map[string]int{"n": 1})
		return env.fail(4, "boom", "it broke", "try again")
	})
	env = requireEnvelope(t, "fail", out)
	if code != 4 || env.OK || env.Error.Code != "boom" || env.Error.Hint != "try again" || compactJSON(t, env.Data) != `{"n":1}` {
		t.Fatalf("fail run: code=%d %s", code, out)
	}

	// A recorded failure can never leave exit 0.
	code, out, _ = run([]string{"--json"}, func(env *envelopeRun) int { return env.fail(0, "x", "y", "") })
	if code != 1 || requireEnvelope(t, "fail0", out).OK {
		t.Fatalf("fail with exit 0 must become exit 1: code=%d %s", code, out)
	}

	// Inactive without --json (and with --json=false): nothing is printed.
	for _, args := range [][]string{{}, {"--json=false"}, {"--", "--json"}} {
		code, out, _ = run(args, func(env *envelopeRun) int { env.payload("demo.run", 1); return 0 })
		if code != 0 || out != "" {
			t.Fatalf("args %v: inactive run printed %q", args, out)
		}
	}
	if !argsRequestJSON([]string{"-json"}) || !argsRequestJSON([]string{"--json=true"}) || argsRequestJSON([]string{"--jsonx"}) {
		t.Fatal("argsRequestJSON mismatch")
	}
}

func compactJSON(t *testing.T, raw []byte) string {
	t.Helper()
	var buf bytes.Buffer
	if err := json.Compact(&buf, raw); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// parseCmdSources parses the non-test Go files of this package.
func parseCmdSources(t *testing.T) (*token.FileSet, map[string]*ast.File) {
	t.Helper()
	fset := token.NewFileSet()
	files := map[string]*ast.File{}
	matches, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range matches {
		if strings.HasSuffix(m, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, m, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		files[m] = f
	}
	return fset, files
}

// TestEnvelopeSurfaceTableMatchesSource derives the --json surfaces from the
// source: every function that registers a flag named "json" (fs.Bool("json", ...)
// or fs.BoolVar(&x, "json", ...)) must be a row of jsonSurfaces and vice versa.
// A new --json command therefore cannot ship without a row, and a row forces the
// surface table in TestEnvelopeEverySurface to exercise it.
//
// The flag-name argument of every Bool/BoolVar call must be a string literal, so
// a constant cannot hide a registration from this scan.
//
// What can still escape: a `--json` flag registered under another type (StringVar
// and friends), registered in a package other than cmd/opskit, or parsed by hand
// from args. The string-literal check
// below narrows the by-hand case; it cannot see output toggled by an env var.
func TestEnvelopeSurfaceTableMatchesSource(t *testing.T) {
	_, files := parseCmdSources(t)
	found := map[string]bool{}
	var nonLiteral []string
	for name, f := range files {
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				idx := -1
				switch sel.Sel.Name {
				case "Bool":
					idx = 0
				case "BoolVar":
					idx = 1
				}
				if idx < 0 || len(call.Args) <= idx {
					return true
				}
				lit, ok := call.Args[idx].(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					nonLiteral = append(nonLiteral, name+": "+fd.Name.Name)
					return true
				}
				if v, _ := strconv.Unquote(lit.Value); v == "json" {
					found[fd.Name.Name] = true
				}
				return true
			})
		}
	}
	if len(nonLiteral) > 0 {
		sort.Strings(nonLiteral)
		t.Errorf("flag-name arguments of Bool/BoolVar must be string literals so a constant cannot hide a --json registration (%d violation(s)): %v", len(nonLiteral), nonLiteral)
	}
	table := map[string]bool{}
	for _, s := range jsonSurfaces {
		if table[s.Func] {
			t.Errorf("duplicate surface row %s", s.Func)
		}
		table[s.Func] = true
		if len(s.Kinds) == 0 {
			t.Errorf("surface %s has no kinds", s.Func)
		}
	}
	var missing, stale []string
	for fn := range found {
		if !table[fn] {
			missing = append(missing, fn)
		}
	}
	for fn := range table {
		if !found[fn] {
			stale = append(stale, fn)
		}
	}
	sort.Strings(missing)
	sort.Strings(stale)
	if len(missing) > 0 {
		t.Errorf("functions register a --json flag but are not in jsonSurfaces (add a row, kinds, and a surfaceCases entry): %v", missing)
	}
	if len(stale) > 0 {
		t.Errorf("jsonSurfaces rows without a --json flag registration: %v", stale)
	}

	// Every kind constant appears in the table and every tabled kind is a constant.
	consts := kindConstants(t, files["envelope.go"])
	tabled := map[string]bool{}
	for _, s := range jsonSurfaces {
		for _, k := range s.Kinds {
			tabled[k] = true
		}
	}
	for _, v := range consts {
		if !tabled[v] {
			t.Errorf("kind %q is declared but no surface emits it", v)
		}
	}
	if len(consts) != len(tabled) {
		t.Errorf("kind constants (%d) and tabled kinds (%d) differ", len(consts), len(tabled))
	}
	for _, k := range consts {
		if !strings.Contains(k, ".") {
			t.Errorf("kind %q must be <verb>.<sub>", k)
		}
	}

	// A literal "--json" argument may appear only where one opskit invokes another.
	allowed := map[string]bool{"previewInstalledBinarySyncPlan": true, "runPostFleetSync": true}
	for name, f := range files {
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				lit, ok := n.(*ast.BasicLit)
				if ok && lit.Kind == token.STRING {
					if v, _ := strconv.Unquote(lit.Value); (v == "--json" || v == "-json") && !allowed[fd.Name.Name] && name != "envelope.go" {
						t.Errorf("%s: %s hand-handles %s; register it as a flag and go through the envelope", name, fd.Name.Name, v)
					}
				}
				return true
			})
		}
	}
}

func kindConstants(t *testing.T, f *ast.File) []string {
	t.Helper()
	var out []string
	for _, decl := range f.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			continue
		}
		for _, spec := range gd.Specs {
			vs := spec.(*ast.ValueSpec)
			for i, n := range vs.Names {
				if !strings.HasPrefix(n.Name, "kind") || i >= len(vs.Values) {
					continue
				}
				if lit, ok := vs.Values[i].(*ast.BasicLit); ok {
					v, _ := strconv.Unquote(lit.Value)
					out = append(out, v)
				}
			}
		}
	}
	return out
}

// TestEnvelopeOnlyHelperWritesJSON forbids encoding JSON to a stream anywhere in
// cmd/opskit except envelope.go: no json.NewEncoder, no writeJSON, and no use of
// the doctor package's own stdout renderers. Together with the surface table this
// is what stops a command from printing its own bare JSON under --json.
//
// json.Marshal and json.MarshalIndent are forbidden outside envelope.go too, with
// one named exception: the adopt plan file writer in runAdopt.
//
// What can still escape: JSON produced by an encoder or marshaller in another
// package that is handed stdout (or returns bytes the command then writes), and
// hand-built JSON text. The runtime table test still catches a registered --json
// surface that prints anything but an envelope.
func TestEnvelopeOnlyHelperWritesJSON(t *testing.T) {
	_, files := parseCmdSources(t)
	for name, f := range files {
		if name == "envelope.go" {
			continue
		}
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				if id, ok := sel.X.(*ast.Ident); ok && id.Name == "json" && (sel.Sel.Name == "Marshal" || sel.Sel.Name == "MarshalIndent") {
					// The single named exception: runAdopt writes the --out-plan file, which is
					// the adopt-plan.schema.json document and also becomes `data` unchanged.
					if name == "adopt.go" && fd.Name.Name == "runAdopt" && sel.Sel.Name == "MarshalIndent" {
						return true
					}
					t.Errorf("%s: %s calls json.%s; only envelope.go may marshal JSON (payloads go through envelopeRun.payload)", name, fd.Name.Name, sel.Sel.Name)
				}
				return true
			})
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.Ident:
				if x.Name == "writeJSON" {
					t.Errorf("%s: writeJSON is gone; go through envelopeRun.payload", name)
				}
			case *ast.SelectorExpr:
				if id, ok := x.X.(*ast.Ident); ok {
					switch {
					case id.Name == "json" && x.Sel.Name == "NewEncoder":
						t.Errorf("%s: json.NewEncoder in a command; only envelope.go may encode JSON to a stream", name)
					case id.Name == "doctor" && (x.Sel.Name == "RenderJSON" || x.Sel.Name == "RenderBoardJSON"):
						t.Errorf("%s: doctor.%s prints bare JSON; use envelopeRun.payload", name, x.Sel.Name)
					}
				}
			}
			return true
		})
	}
}

func TestEnvelopeSchemaRejectsMalformedDocuments(t *testing.T) {
	good := []string{
		`{"envelope":1,"kind":"a.b","ok":true,"data":{"x":1},"warnings":[],"error":null}`,
		`{"envelope":1,"kind":"a.b-c","ok":false,"data":null,"warnings":["w"],"error":{"code":"usage","message":"m","hint":""}}`,
	}
	bad := map[string]string{
		"bare payload":         `{"items":[]}`,
		"unknown version":      `{"envelope":2,"kind":"a.b","ok":true,"data":1,"warnings":[],"error":null}`,
		"bad kind":             `{"envelope":1,"kind":"nodot","ok":true,"data":1,"warnings":[],"error":null}`,
		"ok with error":        `{"envelope":1,"kind":"a.b","ok":true,"data":1,"warnings":[],"error":{"code":"x","message":"m","hint":""}}`,
		"failed without error": `{"envelope":1,"kind":"a.b","ok":false,"data":null,"warnings":[],"error":null}`,
		"missing warnings":     `{"envelope":1,"kind":"a.b","ok":true,"data":1,"error":null}`,
		"extra field":          `{"envelope":1,"kind":"a.b","ok":true,"data":1,"warnings":[],"error":null,"x":1}`,
		"bad error code":       `{"envelope":1,"kind":"a.b","ok":false,"data":null,"warnings":[],"error":{"code":"Bad Code","message":"m","hint":""}}`,
	}
	for _, g := range good {
		if err := formats.ValidateCLIEnvelopeJSON([]byte(g)); err != nil {
			t.Errorf("good document rejected: %v\n%s", err, g)
		}
	}
	for name, b := range bad {
		if err := formats.ValidateCLIEnvelopeJSON([]byte(b)); err == nil {
			t.Errorf("%s: malformed document accepted: %s", name, b)
		}
	}
}

func TestDecodeEnvelopeIsStrict(t *testing.T) {
	var plan syncer.PlanResult
	ok := `{"envelope":1,"kind":"sync.plan","ok":true,"data":{"needs_apply":true,"items":[]},"warnings":[],"error":null}`
	if err := decodeEnvelope([]byte(ok), kindSyncPlan, &plan); err != nil || !plan.NeedsApply {
		t.Fatalf("valid envelope: err=%v plan=%+v", err, plan)
	}
	cases := map[string]struct{ doc, want string }{
		"pre-envelope payload": {`{"needs_apply":true,"items":[]}`, "pre-envelope opskit output"},
		"ok with error":        {`{"envelope":1,"kind":"sync.plan","ok":true,"data":{},"warnings":[],"error":{"code":"x","message":"m","hint":""}}`, "malformed envelope"},
		"upper-case keys":      {`{"Envelope":1,"Kind":"sync.plan","OK":true,"Data":{},"Warnings":[],"Error":null}`, "pre-envelope opskit output"},
		"missing warnings":     {`{"envelope":1,"kind":"sync.plan","ok":true,"data":{},"error":null}`, "malformed envelope"},
		"mixed-case key":       {`{"envelope":1,"kind":"sync.plan","ok":true,"data":{},"Warnings":[],"error":null}`, "malformed envelope"},
		"future envelope":      {`{"envelope":2,"kind":"sync.plan","ok":true,"data":{},"warnings":[],"error":null}`, "unsupported envelope version 2"},
		"other kind":           {`{"envelope":1,"kind":"sync.apply","ok":true,"data":{},"warnings":[],"error":null}`, `unexpected envelope kind "sync.apply"`},
		"failed envelope":      {`{"envelope":1,"kind":"sync.plan","ok":false,"data":null,"warnings":[],"error":{"code":"x","message":"disk full","hint":""}}`, "disk full"},
		"null data":            {`{"envelope":1,"kind":"sync.plan","ok":true,"data":null,"warnings":[],"error":null}`, "carries no data"},
		"not json":             {`hello`, "not a JSON envelope"},
	}
	for name, c := range cases {
		var p syncer.PlanResult
		err := decodeEnvelope([]byte(c.doc), kindSyncPlan, &p)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err=%v, want it to contain %q", name, err, c.want)
		}
	}
}

// TestUpgradePreviewDecodesEnvelopeOrFailsLoudly drives previewInstalledBinarySyncPlan
// through a real child process (this test binary, see TestMain). The old,
// already-installed binary reading a NEW binary's output cannot be fixed; what this
// version guarantees is that it never silently reads an unknown shape as empty.
func TestUpgradePreviewDecodesEnvelopeOrFailsLoudly(t *testing.T) {
	fx := newSurfaceFx(t)
	_, real := fx.cli("sync", "--dry-run", "--machine-only", "--json")
	requireEnvelope(t, "real sync plan", real)

	stub := filepath.Join(fx.tmp, "stub-stdout.json")
	preview := func(doc string) (*syncer.PlanResult, error) {
		if err := os.WriteFile(stub, []byte(doc), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Setenv("OPSKIT_TEST_STUB_STDOUT_FILE", stub)
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		return previewInstalledBinarySyncPlan(context.Background(), exe, paths.Default())
	}

	plan, err := preview(real)
	if err != nil || plan == nil || len(plan.Items) == 0 {
		t.Fatalf("a current envelope must decode into a non-empty preview: plan=%+v err=%v", plan, err)
	}
	for name, doc := range map[string]string{
		"pre-envelope shape": `{"needs_apply":true,"items":[{"action":"create"}]}`,
		"future envelope":    `{"envelope":2,"kind":"sync.plan","ok":true,"data":{"items":[]},"warnings":[],"error":null}`,
		"renamed kind":       `{"envelope":1,"kind":"sync.preview","ok":true,"data":{"items":[]},"warnings":[],"error":null}`,
	} {
		plan, err := preview(doc)
		if err == nil || plan != nil {
			t.Errorf("%s: want an error and no preview, got plan=%+v err=%v", name, plan, err)
		}
	}
}

// TestUpgradePostPreviewFailureIsAWarning: when the freshly installed binary's
// sync preview cannot be read after the upgrade applied, the run still succeeds
// but says so (stderr and envelope warnings) instead of silently reusing the
// pre-upgrade preview.
func TestUpgradePostPreviewFailureIsAWarning(t *testing.T) {
	chk := upgrade.CheckResult{
		CurrentVersion: "v0.1.0", TargetVersion: "v0.2.0", UpdateAvailable: true,
		Location: upgrade.InstallLocation{TargetPath: "/usr/local/bin/opskit", ManagedBy: upgrade.PkgMgrNone},
	}
	deps := testUpgradeDeps(chk, upgrade.ApplyResult{CheckResult: chk, Applied: true}, nil, false)
	deps.postSyncPlan = func(context.Context, string, paths.Resolver) (*syncer.PlanResult, error) {
		return nil, errors.New("unsupported envelope version 2")
	}
	var out, errBuf bytes.Buffer
	code := runUpgradeWithDeps([]string{"--yes", "--json"}, strings.NewReader(""), &out, &errBuf, deps)
	env := requireEnvelope(t, "upgrade-post-preview", out.String())
	if code != 0 || !env.OK || len(env.Warnings) != 1 || !strings.Contains(env.Warnings[0], "unsupported envelope version 2") {
		t.Fatalf("exit=%d env=%s", code, out.String())
	}
	if !strings.Contains(errBuf.String(), "warning: post-upgrade sync preview unavailable") {
		t.Fatalf("stderr must carry the warning: %q", errBuf.String())
	}
}

var errCodePattern = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

// declaredErrorCodes returns the values of the errCode* constants in envelope.go.
func declaredErrorCodes(t *testing.T) map[string]bool {
	t.Helper()
	_, files := parseCmdSources(t)
	out := map[string]bool{}
	for _, decl := range files["envelope.go"].Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			continue
		}
		for _, spec := range gd.Specs {
			vs := spec.(*ast.ValueSpec)
			for i, n := range vs.Names {
				if strings.HasPrefix(n.Name, "errCode") && i < len(vs.Values) {
					if lit, ok := vs.Values[i].(*ast.BasicLit); ok {
						v, _ := strconv.Unquote(lit.Value)
						out[v] = true
					}
				}
			}
		}
	}
	return out
}

// TestEnvelopeErrorCodesAreDeclared: every error code cmd/opskit emits is one of
// the errCode* constants (error.code is the machine contract), and each
// constant matches the schema's code pattern.
func TestEnvelopeErrorCodesAreDeclared(t *testing.T) {
	codes := declaredErrorCodes(t)
	for _, want := range []string{"usage", "command_failed", "encode_failed", "internal_error"} {
		if !codes[want] {
			t.Errorf("errCode constant for %q is missing", want)
		}
	}
	for c := range codes {
		if !errCodePattern.MatchString(c) {
			t.Errorf("code %q does not match the schema pattern", c)
		}
	}
	_, files := parseCmdSources(t)
	isDeclared := func(e ast.Expr) bool {
		id, ok := e.(*ast.Ident)
		// `code` is the parameter of failBeforeStart and the variable in
		// emitUpgradeError, both assigned only from errCode* constants.
		return ok && (strings.HasPrefix(id.Name, "errCode") || id.Name == "code")
	}
	for name, f := range files {
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.CallExpr:
				if sel, ok := x.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "fail" && len(x.Args) == 4 && !isDeclared(x.Args[1]) {
					t.Errorf("%s: fail() must be given an errCode* constant", name)
				}
				if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "failBeforeStart" && len(x.Args) == 7 && !isDeclared(x.Args[5]) {
					t.Errorf("%s: failBeforeStart() must be given an errCode* constant", name)
				}
			case *ast.CompositeLit:
				if id, ok := x.Type.(*ast.Ident); ok && id.Name == "envelopeError" {
					for _, el := range x.Elts {
						if kv, ok := el.(*ast.KeyValueExpr); ok {
							if k, ok := kv.Key.(*ast.Ident); ok && k.Name == "Code" && !isDeclared(kv.Value) {
								t.Errorf("%s: envelopeError.Code must be an errCode* constant", name)
							}
						}
					}
				}
			}
			return true
		})
	}
}

// TestEnvelopeFinishOnPanic: a panicking command must not leave a success
// envelope behind; the run is reported as internal_error / exit 1 and the
// original panic value propagates.
func TestEnvelopeFinishOnPanic(t *testing.T) {
	var out, errBuf bytes.Buffer
	var recovered any
	func() {
		defer func() { recovered = recover() }()
		func() (code int) {
			env, _ := beginEnvelope([]string{"--json"}, "demo.run", &out, &errBuf)
			defer env.finish(&code)
			env.payload("demo.run", map[string]int{"n": 1})
			panic("boom")
		}()
	}()
	if recovered != "boom" {
		t.Fatalf("original panic value must propagate, got %v", recovered)
	}
	env := requireEnvelope(t, "panic", out.String())
	if env.OK || env.Error == nil || env.Error.Code != errCodeInternalError || !strings.Contains(env.Error.Message, "boom") || string(env.Data) != "null" {
		t.Fatalf("panic must print ok:false internal_error: %s", out.String())
	}

	// An inactive run (no --json) does not interfere with the panic.
	out.Reset()
	recovered = nil
	func() {
		defer func() { recovered = recover() }()
		func() (code int) {
			env, _ := beginEnvelope(nil, "demo.run", &out, &errBuf)
			defer env.finish(&code)
			panic("quiet")
		}()
	}()
	if recovered != "quiet" || out.Len() != 0 {
		t.Fatalf("inactive run: recovered=%v stdout=%q", recovered, out.String())
	}
}

// TestEnvelopeDerivedMessageIsValidUTF8: the 500-byte cut never splits a character.
func TestEnvelopeDerivedMessageIsValidUTF8(t *testing.T) {
	long := strings.Repeat("a", maxErrorMessageBytes-1) + "é" + "tail"
	var out, errBuf bytes.Buffer
	code := func() (code int) {
		env, stderr := beginEnvelope([]string{"--json"}, "demo.run", &out, &errBuf)
		defer env.finish(&code)
		fmt.Fprintln(stderr, long)
		return 1
	}()
	env := requireEnvelope(t, "utf8", out.String())
	if code != 1 || !utf8.ValidString(env.Error.Message) || len(env.Error.Message) > maxErrorMessageBytes {
		t.Fatalf("message must be valid UTF-8 and <= %d bytes: len=%d valid=%v", maxErrorMessageBytes, len(env.Error.Message), utf8.ValidString(env.Error.Message))
	}
	if got := truncateUTF8("héllo", 2); got != "h" {
		t.Fatalf("truncateUTF8 split a character: %q", got)
	}
}

// TestEnvelopeDocumentedNonEnvelopeCases pins the cases the guarantee does NOT
// cover, exactly as documented in the README, the schema and the cliEnvelope doc
// comment: they print no envelope. If one of these starts printing an envelope,
// update the three places that state the guarantee.
func TestEnvelopeDocumentedNonEnvelopeCases(t *testing.T) {
	fx := newSurfaceFx(t)
	cases := []struct {
		name     string
		args     []string
		wantExit int
	}{
		{"group command without subcommand", []string{"fleet"}, 2},
		{"group command with unknown subcommand", []string{"fleet", "bogus", "--json"}, 2},
		{"docs group with unknown subcommand", []string{"docs", "bogus", "--json"}, 2},
		{"malformed boolean value", []string{"sync", "--json=maybe"}, 2},
		{"--json after a positional argument", []string{"docs", "lint", "--repo", fx.repo, "extra", "--json"}, 0},
	}
	for _, c := range cases {
		code, out := fx.cli(c.args...)
		if code != c.wantExit {
			t.Errorf("%s: exit %d, want %d", c.name, code, c.wantExit)
		}
		if strings.Contains(out, `"envelope"`) || strings.HasPrefix(strings.TrimSpace(out), "{") {
			t.Errorf("%s: must print no envelope, got: %.200s", c.name, out)
		}
	}
}
