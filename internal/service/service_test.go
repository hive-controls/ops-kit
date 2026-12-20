package service

import (
	"context"
	"encoding/xml"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestRenderLaunchdPlistGolden(t *testing.T) {
	t.Parallel()

	got, err := RenderLaunchdPlist(ServiceSpec{
		BinaryPath:  "/opt/homebrew/bin/opskit",
		DataDir:     "/Users/example/.local/share/ops-kit",
		ConfigDir:   "/Users/example/.config/ops-kit",
		HomeDir:     "/Users/example",
		PollSeconds: 15,
	})
	if err != nil {
		t.Fatalf("RenderLaunchdPlist: %v", err)
	}

	wantBytes, err := os.ReadFile(filepath.Join("testdata", "launchd.plist.golden"))
	if err != nil {
		t.Fatalf("read golden: %v", err)
	}
	want := strings.ReplaceAll(string(wantBytes), "\r\n", "\n")
	if got != want {
		t.Fatalf("launchd plist mismatch:\ngot:\n%s\nwant:\n%s", got, want)
	}
}

func TestRenderSystemdUnitGolden(t *testing.T) {
	t.Parallel()

	got, err := RenderSystemdUnit(ServiceSpec{
		BinaryPath:  "/usr/local/bin/opskit",
		DataDir:     "/home/example/.local/share/ops-kit",
		ConfigDir:   "/home/example/.config/ops-kit",
		HomeDir:     "/home/example",
		PollSeconds: 15,
		EnvFile:     "%h/.config/ops-kit/daemon.env",
	})
	if err != nil {
		t.Fatalf("RenderSystemdUnit: %v", err)
	}

	wantBytes, err := os.ReadFile(filepath.Join("testdata", "systemd.service.golden"))
	if err != nil {
		t.Fatalf("read golden: %v", err)
	}
	want := strings.ReplaceAll(string(wantBytes), "\r\n", "\n")
	if got != want {
		t.Fatalf("systemd unit mismatch:\ngot:\n%s\nwant:\n%s", got, want)
	}
}

func TestRenderTaskSchedulerXMLGolden(t *testing.T) {
	t.Parallel()

	got, err := RenderTaskSchedulerXML(ServiceSpec{
		WindowsUserID: "S-1-5-21-1000000001-1000000002-1000000003-1001",
		BinaryPath:    `C:\Users\example\bin\opskit.exe`,
		DataDir:       `C:\Users\example\AppData\Local\ops-kit`,
		ConfigDir:     `C:\Users\example\AppData\Roaming\ops-kit`,
		HomeDir:       `C:\Users\example`,
		PollSeconds:   15,
	})
	if err != nil {
		t.Fatalf("RenderTaskSchedulerXML: %v", err)
	}

	wantBytes, err := os.ReadFile(filepath.Join("testdata", "taskschd.xml.golden"))
	if err != nil {
		t.Fatalf("read golden: %v", err)
	}
	want := strings.ReplaceAll(string(wantBytes), "\r\n", "\n")
	if got != want {
		t.Fatalf("task scheduler xml mismatch:\ngot:\n%s\nwant:\n%s", got, want)
	}
}

// TestTaskSchedulerStartsDaemonWithoutWindow pins the Windows login task to the
// headless console host. A task that names opskit.exe as its command opens a
// console window, and closing that window stops the daemon.
func TestTaskSchedulerStartsDaemonWithoutWindow(t *testing.T) {
	t.Parallel()

	const bin = `C:\Program Files\ops kit\opskit.exe`
	const dataDir = `C:\Users\example\AppData\Local\ops-kit`
	out, err := RenderTaskSchedulerXML(ServiceSpec{BinaryPath: bin, DataDir: dataDir, PollSeconds: 20})
	if err != nil {
		t.Fatalf("RenderTaskSchedulerXML: %v", err)
	}
	var doc taskDocument
	if err := xml.Unmarshal(decodeTaskSchedulerXMLBytes([]byte(out)), &doc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got, want := doc.Actions.Exec.Command, `%SystemRoot%\System32\conhost.exe`; got != want {
		t.Fatalf("Command = %q, want %q (opskit.exe as the command opens a console window)", got, want)
	}
	if got, want := doc.Actions.Exec.Arguments, `--headless "C:\Program Files\ops kit\opskit.exe" daemon run --poll-seconds 20 --data-dir "C:\Users\example\AppData\Local\ops-kit"`; got != want {
		t.Fatalf("Arguments = %q, want %q", got, want)
	}

	if _, err := RenderTaskSchedulerXML(ServiceSpec{BinaryPath: `C:\bin\a"b.exe`}); err == nil {
		t.Fatal("expected an error for a double quote in BinaryPath")
	}

	// InspectManifest reads the binary from the console host's arguments, and
	// marks a task in the old form (opskit.exe as the command) as opening a window.
	oldDoc := doc
	oldDoc.Actions.Exec.Command = bin
	oldDoc.Actions.Exec.Arguments = "daemon run --poll-seconds 15"
	oldBody, err := xml.MarshalIndent(oldDoc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name        string
		content     string
		opensWindow bool
		dataDir     string
	}{
		{"headless", out, false, dataDir},
		// The old form names no --data-dir: it serves the default data directory.
		{"old_form", taskXMLHeader + string(oldBody) + "\n", true, ""},
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, WindowsTaskName+".xml"), encodeTaskSchedulerXMLBytes(tc.content), 0o600); err != nil {
			t.Fatal(err)
		}
		info, err := InspectManifest(Options{TargetOS: "windows", ManifestDir: dir})
		if err != nil || !info.Installed || info.BinaryPath != bin || info.DataDir != tc.dataDir || info.OpensConsoleWindow != tc.opensWindow {
			t.Fatalf("%s: InspectManifest = %+v, %v; want binary %q, data dir %q, OpensConsoleWindow=%t", tc.name, info, err, bin, tc.dataDir, tc.opensWindow)
		}
	}

	for _, tc := range []struct {
		command, args string
		want          taskAction
	}{
		{`C:\Windows\System32\CONHOST.EXE`, `--headless C:\bin\opskit.exe daemon run`, taskAction{Binary: `C:\bin\opskit.exe`, Headless: true}},
		{`%SystemRoot%\System32\conhost.exe`, `"C:\bin\opskit.exe" daemon run`, taskAction{Binary: `%SystemRoot%\System32\conhost.exe`}},
		// An unclosed quote runs to the end, as Windows reads it.
		{`%SystemRoot%\System32\conhost.exe`, `--headless "C:\bin\opskit.exe daemon run`, taskAction{Binary: `C:\bin\opskit.exe daemon run`, Headless: true}},
		{`%SystemRoot%\System32\conhost.exe`, `--headless`, taskAction{Binary: `%SystemRoot%\System32\conhost.exe`}},
		{`C:\bin\opskit.exe`, `daemon run`, taskAction{Binary: `C:\bin\opskit.exe`}},
		{`conhost.exe`, `--headless "C:\o k\opskit.exe" daemon run --data-dir "D:\\" --config-dir=C:\cfg`, taskAction{Binary: `C:\o k\opskit.exe`, Headless: true, DataDir: `D:\`, ConfigDir: `C:\cfg`}},
		// One backslash before the closing quote escapes it, as Windows reads it.
		{`conhost.exe`, `--headless "C:\opskit.exe" daemon run --data-dir "D:\" x`, taskAction{Binary: `C:\opskit.exe`, Headless: true, DataDir: `D:" x`}},
	} {
		if got := parseTaskExec(taskExec{Command: tc.command, Arguments: tc.args}); got != tc.want {
			t.Fatalf("parseTaskExec(%q, %q) = %+v, want %+v", tc.command, tc.args, got, tc.want)
		}
	}

	// Every path the renderer quotes reads back unchanged, including the ones a
	// trailing backslash would break without escaping.
	for _, dir := range []string{`C:\`, `D:\ops kit\`, `C:\a\\`, `\\server\share\ops-kit`, `C:\Users\example\AppData\Local\ops-kit`} {
		body, err := RenderTaskSchedulerXML(ServiceSpec{BinaryPath: bin, DataDir: dir, ConfigDir: dir + `cfg`})
		if err != nil {
			t.Fatal(err)
		}
		var d taskDocument
		if err := xml.Unmarshal(decodeTaskSchedulerXMLBytes([]byte(body)), &d); err != nil {
			t.Fatal(err)
		}
		got := parseTaskExec(d.Actions.Exec)
		if got.Binary != bin || got.DataDir != dir || got.ConfigDir != dir+`cfg` {
			t.Fatalf("dir %q: read back %+v from %q", dir, got, d.Actions.Exec.Arguments)
		}
	}
	if _, err := RenderTaskSchedulerXML(ServiceSpec{BinaryPath: bin, DataDir: `C:\a"b`}); err == nil {
		t.Fatal("expected an error for a double quote in DataDir")
	}
}

func TestRenderXMLEscapingAndRoundTrip(t *testing.T) {
	t.Parallel()

	spec := ServiceSpec{
		BinaryPath:  `/opt/apps/a&b <dev> "quoted"/opskit`,
		DataDir:     `/Users/example/data & "logs" <1>`,
		ConfigDir:   `/Users/example/cfg & <main>`,
		HomeDir:     `/Users/example/home&1`,
		PollSeconds: 0, // defaults to DefaultPollSeconds
	}

	plistOut, err := RenderLaunchdPlist(spec)
	if err != nil {
		t.Fatalf("RenderLaunchdPlist special chars: %v", err)
	}
	if !strings.Contains(plistOut, "&amp;") || !strings.Contains(plistOut, "&lt;") {
		t.Fatalf("expected XML-escaped entities in plist:\n%s", plistOut)
	}

	var parsedPlist struct {
		XMLName xml.Name `xml:"plist"`
		Version string   `xml:"version,attr"`
		Dict    struct {
			Keys []string `xml:"key"`
			Vals []struct {
				XMLName xml.Name
				Text    string   `xml:",chardata"`
				Items   []string `xml:"string"`
			} `xml:",any"`
		} `xml:"dict"`
	}
	if err := xml.Unmarshal([]byte(plistOut), &parsedPlist); err != nil {
		t.Fatalf("plist xml.Unmarshal round-trip failed: %v\n%s", err, plistOut)
	}
	var foundBinaryArg, foundWorkingDir bool
	for _, elem := range parsedPlist.Dict.Vals {
		if elem.XMLName.Local == "array" && len(elem.Items) == 5 && elem.Items[0] == spec.BinaryPath && elem.Items[4] == "15" {
			foundBinaryArg = true
		}
		if elem.XMLName.Local == "string" && elem.Text == spec.DataDir {
			foundWorkingDir = true
		}
	}
	if !foundBinaryArg || !foundWorkingDir {
		t.Fatalf("plist round-trip missing unescaped values: binary=%v workdir=%v", foundBinaryArg, foundWorkingDir)
	}

	winSpec := ServiceSpec{
		BinaryPath: `C:\Users\example\A&B <Tools>\opskit v2.exe`,
		DataDir:    `C:\Users\example\AppData\Local\ops&kit <1>`,
	}
	winOut, err := RenderTaskSchedulerXML(winSpec)
	if err != nil {
		t.Fatalf("RenderTaskSchedulerXML special chars: %v", err)
	}
	var parsedTask taskDocument
	if err := xml.Unmarshal(decodeTaskSchedulerXMLBytes([]byte(winOut)), &parsedTask); err != nil {
		t.Fatalf("task xml.Unmarshal round-trip failed: %v\n%s", err, winOut)
	}
	if got := parseTaskExec(parsedTask.Actions.Exec); got.Binary != winSpec.BinaryPath || !got.Headless || got.DataDir != winSpec.DataDir {
		t.Fatalf("round-trip %+v, want binary %q and data dir %q, headless", got, winSpec.BinaryPath, winSpec.DataDir)
	}
	if parsedTask.Actions.Exec.WorkingDirectory != winSpec.DataDir {
		t.Fatalf("round-trip WorkingDirectory=%q, want %q", parsedTask.Actions.Exec.WorkingDirectory, winSpec.DataDir)
	}
	if parsedTask.Principals.Principal.LogonType != "InteractiveToken" || parsedTask.Principals.Principal.RunLevel != "LeastPrivilege" {
		t.Fatalf("unexpected principal: %+v", parsedTask.Principals.Principal)
	}
	if parsedTask.Settings.ExecutionTimeLimit != "PT0S" || parsedTask.Settings.MultipleInstancesPolicy != "IgnoreNew" {
		t.Fatalf("unexpected settings: %+v", parsedTask.Settings)
	}
}

func TestRenderValidationAndSystemdQuoting(t *testing.T) {
	t.Parallel()

	if _, err := RenderLaunchdPlist(ServiceSpec{DataDir: "/tmp/data"}); err == nil {
		t.Fatal("expected error for missing BinaryPath")
	}
	if _, err := RenderLaunchdPlist(ServiceSpec{BinaryPath: "/usr/bin/opskit"}); err == nil {
		t.Fatal("expected error for missing DataDir in launchd plist")
	}
	if _, err := RenderSystemdUnit(ServiceSpec{BinaryPath: "/usr/bin/opskit\nExecStart=/bin/evil"}); err == nil {
		t.Fatal("expected error for newline injection in BinaryPath")
	}
	if _, err := RenderSystemdUnit(ServiceSpec{BinaryPath: "/usr/bin/opskit", EnvFile: "/tmp/a\r\nb"}); err == nil {
		t.Fatal("expected error for CR/LF in EnvFile")
	}
	if _, err := RenderTaskSchedulerXML(ServiceSpec{BinaryPath: "/usr/bin/opskit\x00"}); err == nil {
		t.Fatal("expected error for NUL byte in BinaryPath")
	}

	unit, err := RenderSystemdUnit(ServiceSpec{
		BinaryPath: `/opt/ops kit/bin/"opskit"`,
		DataDir:    `/home/example/ops data`,
		EnvFile:    `/home/example/my env/daemon.env`,
	})
	if err != nil {
		t.Fatalf("RenderSystemdUnit spaces/quotes: %v", err)
	}
	if !strings.Contains(unit, `ExecStart="/opt/ops kit/bin/\"opskit\"" daemon run --poll-seconds 15`) {
		t.Fatalf("unexpected ExecStart quoting in:\n%s", unit)
	}
	if !strings.Contains(unit, `WorkingDirectory="/home/example/ops data"`) {
		t.Fatalf("unexpected WorkingDirectory quoting in:\n%s", unit)
	}
	if !strings.Contains(unit, `EnvironmentFile=-"/home/example/my env/daemon.env"`) {
		t.Fatalf("unexpected EnvironmentFile quoting in:\n%s", unit)
	}
}

func TestResolveStableBinary(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	binExplicit := filepath.Join(tmp, "opskit-explicit")
	binPath := filepath.Join(tmp, "opskit-lookpath")
	binExe := filepath.Join(tmp, "opskit-exe")
	for _, p := range []string{binExplicit, binPath, binExe} {
		if err := os.WriteFile(p, []byte("stub"), 0o755); err != nil {
			t.Fatalf("write stub %s: %v", p, err)
		}
	}

	got, err := resolveStableBinary(
		binExplicit,
		func(string) (string, error) { return binPath, nil },
		func() (string, error) { return binExe, nil },
		os.Stat,
	)
	if err != nil || got != binExplicit {
		t.Fatalf("explicit resolution: got=(%q, %v), want %q", got, err, binExplicit)
	}

	got, err = resolveStableBinary(
		"",
		func(string) (string, error) { return binPath, nil },
		func() (string, error) { return binExe, nil },
		os.Stat,
	)
	if err != nil || got != binPath {
		t.Fatalf("lookpath resolution: got=(%q, %v), want %q", got, err, binPath)
	}

	got, err = resolveStableBinary(
		"",
		func(string) (string, error) { return filepath.Join(tmp, "missing-lookpath"), nil },
		func() (string, error) { return binExe, nil },
		os.Stat,
	)
	if err != nil || got != binExe {
		t.Fatalf("executable fallback: got=(%q, %v), want %q", got, err, binExe)
	}

	if _, err := resolveStableBinary(filepath.Join(tmp, "does-not-exist"), nil, nil, os.Stat); err == nil {
		t.Fatal("expected error for non-existent explicit binary")
	}
	if _, err := resolveStableBinary(tmp, nil, nil, os.Stat); err == nil {
		t.Fatal("expected error when binary path is a directory")
	}
	if _, err := resolveStableBinary("", func(string) (string, error) { return "", errors.New("not found") }, func() (string, error) { return "", nil }, os.Stat); err == nil {
		t.Fatal("expected error when all binary candidates are empty")
	}
}

func TestDetectLegacyRelay(t *testing.T) {
	t.Parallel()

	cleanHome := t.TempDir()
	if info := DetectLegacyRelay(cleanHome); info.Detected || info.Warning != "" {
		t.Fatalf("expected clean home to report no legacy relay, got %+v", info)
	}
	if info := DetectLegacyRelay(""); info.Detected {
		t.Fatalf("expected empty home to report no legacy relay, got %+v", info)
	}

	dirtyHome := t.TempDir()
	files := []string{
		filepath.Join(dirtyHome, ".claude", "claude-ops", "state", "rooms-relay", "relay.lock"),
		filepath.Join(dirtyHome, "Library", "LaunchAgents", "com.claude-ops.rooms-relay.plist"),
		filepath.Join(dirtyHome, ".config", "systemd", "user", "rooms-relay.service"),
	}
	for _, f := range files {
		if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", f, err)
		}
		if err := os.WriteFile(f, []byte("legacy"), 0o644); err != nil {
			t.Fatalf("write %s: %v", f, err)
		}
	}

	info := DetectLegacyRelay(dirtyHome)
	if !info.Detected {
		t.Fatalf("expected legacy relay to be detected")
	}
	if len(info.FoundPaths) != 3 {
		t.Fatalf("expected 3 found paths, got %d: %v", len(info.FoundPaths), info.FoundPaths)
	}
	for _, needle := range []string{"relay/claim", "com.claude-ops.rooms-relay", "rooms-relay.service", "relay.lock"} {
		if !strings.Contains(info.Warning, needle) {
			t.Fatalf("expected warning to mention %q, got %q", needle, info.Warning)
		}
	}

	hiveHome := t.TempDir()
	hivePlist := filepath.Join(hiveHome, "Library", "LaunchAgents", "com.hive.rooms-relay.plist")
	if err := os.MkdirAll(filepath.Dir(hivePlist), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hivePlist, []byte("<plist/>"), 0o644); err != nil {
		t.Fatal(err)
	}
	hiveInfo := DetectLegacyRelay(hiveHome)
	if !hiveInfo.Detected || hiveInfo.LaunchAgentPath != hivePlist || !strings.Contains(hiveInfo.Warning, "com.hive.rooms-relay") {
		t.Fatalf("expected com.hive.rooms-relay detection, got %+v", hiveInfo)
	}
}

func TestInstallDryRunAllOSes(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	lockPath := filepath.Join(home, ".claude", "claude-ops", "state", "rooms-relay", "relay.lock")
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(lockPath, []byte("1234"), 0o644); err != nil {
		t.Fatalf("write lock: %v", err)
	}

	cases := []struct {
		targetOS    string
		wantContain string
	}{
		{"darwin", "<string>com.hive-controls.opskit-daemon</string>"},
		{"linux", "WantedBy=default.target"},
		{"windows", "<LogonType>InteractiveToken</LogonType>"},
	}

	for _, tc := range cases {
		t.Run(tc.targetOS, func(t *testing.T) {
			called := false
			report, err := Install(context.Background(), Options{
				TargetOS: tc.targetOS,
				DryRun:   true,
				HomeDir:  home,
				Spec: ServiceSpec{
					BinaryPath: "/opt/bin/opskit",
					DataDir:    filepath.Join(home, "data"),
					ConfigDir:  filepath.Join(home, "config"),
				},
				Exec: func(context.Context, string, ...string) ([]byte, error) {
					called = true
					return nil, nil
				},
			})
			if err != nil {
				t.Fatalf("DryRun Install(%s): %v", tc.targetOS, err)
			}
			if called {
				t.Fatalf("DryRun Install(%s) must not execute external commands", tc.targetOS)
			}
			if report.Changed || !report.DryRun || report.TargetOS != tc.targetOS {
				t.Fatalf("unexpected DryRun report metadata: %+v", report)
			}
			if report.ManifestPath == "" || !strings.Contains(report.ManifestContent, tc.wantContain) {
				t.Fatalf("unexpected DryRun manifest: path=%q content=%q", report.ManifestPath, report.ManifestContent)
			}
			if _, statErr := os.Stat(report.ManifestPath); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("DryRun must not write manifest %s", report.ManifestPath)
			}
			if report.LegacyRelayWarning == "" {
				t.Fatalf("expected LegacyRelayWarning on DryRun")
			}
		})
	}
}

type recordedCall struct {
	name string
	args []string
}

func TestLaunchdManagerLifecycle(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	manifestDir := t.TempDir()
	bin := filepath.Join(home, "opskit")
	if err := os.WriteFile(bin, []byte("bin"), 0o755); err != nil {
		t.Fatalf("write bin: %v", err)
	}

	var calls []recordedCall
	mockExec := func(_ context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, recordedCall{name: name, args: append([]string(nil), args...)})
		if len(args) > 0 && args[0] == "bootout" {
			return []byte("Boot-out failed: 3: No such process"), errors.New("exit status 3")
		}
		if len(args) > 0 && args[0] == "print" {
			return []byte("\tstate = running\n\tpid = 4242\n"), nil
		}
		return []byte("ok"), nil
	}

	opts := Options{
		TargetOS:    "darwin",
		UID:         501,
		HomeDir:     home,
		ManifestDir: manifestDir,
		Backup:      true,
		Now:         func() time.Time { return time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC) },
		Spec: ServiceSpec{
			BinaryPath:  bin,
			DataDir:     filepath.Join(home, "data"),
			ConfigDir:   filepath.Join(home, "config"),
			PollSeconds: 10,
		},
		Exec: mockExec,
	}

	rep, err := Install(context.Background(), opts)
	if err != nil {
		t.Fatalf("launchd Install: %v", err)
	}
	if !rep.Changed {
		t.Fatalf("expected first Install Changed=true")
	}
	wantPlist := filepath.Join(manifestDir, LaunchdLabel+".plist")
	if rep.ManifestPath != wantPlist {
		t.Fatalf("ManifestPath=%q, want %q", rep.ManifestPath, wantPlist)
	}
	if len(calls) != 2 ||
		!reflect.DeepEqual(calls[0], recordedCall{"launchctl", []string{"bootout", "gui/501/" + LaunchdLabel}}) ||
		!reflect.DeepEqual(calls[1], recordedCall{"launchctl", []string{"bootstrap", "gui/501", wantPlist}}) {
		t.Fatalf("unexpected launchctl calls: %+v", calls)
	}

	// Second install with same spec should report Changed=false.
	rep2, err := Install(context.Background(), opts)
	if err != nil {
		t.Fatalf("launchd second Install: %v", err)
	}
	if rep2.Changed {
		t.Fatalf("expected idempotent Install Changed=false")
	}

	// Status check.
	st, err := Status(context.Background(), opts)
	if err != nil {
		t.Fatalf("launchd Status: %v", err)
	}
	if !st.ManifestInstalled || !st.Loaded || !st.Running || st.PID != 4242 {
		t.Fatalf("unexpected launchd status: %+v", st)
	}

	// Uninstall.
	calls = nil
	uninst, err := Uninstall(context.Background(), opts)
	if err != nil {
		t.Fatalf("launchd Uninstall: %v", err)
	}
	if !uninst.Changed {
		t.Fatalf("expected Uninstall Changed=true")
	}
	if _, err := os.Stat(wantPlist); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected plist removed after Uninstall, stat err=%v", err)
	}
}

func TestSystemdManagerLifecycle(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	manifestDir := t.TempDir()
	var calls []recordedCall
	mockExec := func(_ context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, recordedCall{name: name, args: append([]string(nil), args...)})
		if len(args) >= 2 && args[1] == "show" {
			return []byte("LoadState=loaded\nActiveState=active\nSubState=running\nMainPID=7777\n"), nil
		}
		return []byte("ok"), nil
	}

	opts := Options{
		TargetOS:    "linux",
		HomeDir:     home,
		ManifestDir: manifestDir,
		Spec: ServiceSpec{
			BinaryPath:  "/usr/local/bin/opskit",
			DataDir:     "/home/example/.local/share/ops-kit",
			ConfigDir:   "/home/example/.config/ops-kit",
			PollSeconds: 20,
			EnvFile:     "%h/.config/ops-kit/daemon.env",
		},
		Exec: mockExec,
	}

	rep, err := Install(context.Background(), opts)
	if err != nil {
		t.Fatalf("systemd Install: %v", err)
	}
	if !rep.Changed {
		t.Fatalf("expected Changed=true")
	}
	if len(calls) != 3 ||
		!reflect.DeepEqual(calls[0], recordedCall{"systemctl", []string{"--user", "daemon-reload"}}) ||
		!reflect.DeepEqual(calls[1], recordedCall{"systemctl", []string{"--user", "enable", "--now", SystemdUnitName}}) ||
		!reflect.DeepEqual(calls[2], recordedCall{"systemctl", []string{"--user", "restart", SystemdUnitName}}) {
		t.Fatalf("unexpected systemctl install calls: %+v", calls)
	}

	st, err := Status(context.Background(), opts)
	if err != nil {
		t.Fatalf("systemd Status: %v", err)
	}
	if !st.ManifestInstalled || !st.Loaded || !st.Running || st.PID != 7777 {
		t.Fatalf("unexpected systemd status: %+v", st)
	}

	calls = nil
	uninst, err := Uninstall(context.Background(), opts)
	if err != nil {
		t.Fatalf("systemd Uninstall: %v", err)
	}
	if !uninst.Changed {
		t.Fatalf("expected Uninstall Changed=true")
	}
	if len(calls) != 2 ||
		!reflect.DeepEqual(calls[0], recordedCall{"systemctl", []string{"--user", "disable", "--now", SystemdUnitName}}) ||
		!reflect.DeepEqual(calls[1], recordedCall{"systemctl", []string{"--user", "daemon-reload"}}) {
		t.Fatalf("unexpected systemctl uninstall calls: %+v", calls)
	}
}

func TestTaskSchedulerManagerLifecycle(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	manifestDir := t.TempDir()
	var calls []recordedCall
	mockExec := func(_ context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, recordedCall{name: name, args: append([]string(nil), args...)})
		if len(args) > 0 && args[0] == "/Query" {
			return []byte("TaskName: \\opskit-daemon\r\nStatus:   Running\r\n"), nil
		}
		return []byte("SUCCESS"), nil
	}

	opts := Options{
		TargetOS:    "windows",
		HomeDir:     home,
		ManifestDir: manifestDir,
		Spec: ServiceSpec{
			BinaryPath:  `C:\Users\example\bin\opskit.exe`,
			DataDir:     `C:\Users\example\AppData\Local\ops-kit`,
			PollSeconds: 15,
		},
		Exec: mockExec,
	}

	rep, err := Install(context.Background(), opts)
	if err != nil {
		t.Fatalf("taskschd Install: %v", err)
	}
	wantXML := filepath.Join(manifestDir, WindowsTaskName+".xml")
	if !rep.Changed || rep.ManifestPath != wantXML {
		t.Fatalf("unexpected taskschd report: %+v", rep)
	}
	onDisk, err := os.ReadFile(wantXML)
	if err != nil {
		t.Fatalf("read installed task xml: %v", err)
	}
	if len(onDisk) < 4 || onDisk[0] != 0xFF || onDisk[1] != 0xFE {
		t.Fatalf("expected UTF-16LE BOM on installed task XML, got prefix %x", onDisk[:min(len(onDisk), 4)])
	}
	decodedOnDisk := string(decodeTaskSchedulerXMLBytes(onDisk))
	if strings.Contains(strings.ToLower(string(onDisk)), `encoding="utf-8"`) || !strings.Contains(decodedOnDisk, `C:\Users\example\bin\opskit.exe`) {
		t.Fatalf("unexpected installed task XML content: %s", decodedOnDisk)
	}
	if _, parsedBin, parsedInst, err := InspectManifestBinaryPath(Options{TargetOS: "windows", ManifestDir: manifestDir}); err != nil || !parsedInst || parsedBin != `C:\Users\example\bin\opskit.exe` {
		t.Fatalf("InspectManifestBinaryPath on UTF-16LE file = (%q, %t, %v)", parsedBin, parsedInst, err)
	}
	// Re-installing unchanged manifest is idempotent (Changed == false).
	rep2, err := Install(context.Background(), opts)
	if err != nil {
		t.Fatalf("taskschd second Install: %v", err)
	}
	if rep2.Changed {
		t.Fatalf("expected second Install Changed=false on identical UTF-16LE manifest")
	}
	// Reset calls slice expectation check below to account for second Install's 2 calls.
	// The task is created from a file beside the copy, which is gone afterwards.
	if _, err := os.Stat(wantXML + ".new"); !os.IsNotExist(err) {
		t.Fatalf("the file the task was created from must be removed, stat err=%v", err)
	}
	if len(calls) != 4 ||
		!reflect.DeepEqual(calls[0], recordedCall{"schtasks.exe", []string{"/Create", "/TN", WindowsTaskName, "/XML", wantXML + ".new", "/F"}}) ||
		!reflect.DeepEqual(calls[1], recordedCall{"schtasks.exe", []string{"/Run", "/TN", WindowsTaskName}}) ||
		!reflect.DeepEqual(calls[2], recordedCall{"schtasks.exe", []string{"/Create", "/TN", WindowsTaskName, "/XML", wantXML + ".new", "/F"}}) ||
		!reflect.DeepEqual(calls[3], recordedCall{"schtasks.exe", []string{"/Run", "/TN", WindowsTaskName}}) {
		t.Fatalf("unexpected schtasks install calls: %+v", calls)
	}

	st, err := Status(context.Background(), opts)
	if err != nil {
		t.Fatalf("taskschd Status: %v", err)
	}
	if !st.ManifestInstalled || !st.Loaded || !st.Running {
		t.Fatalf("unexpected taskschd status: %+v", st)
	}

	calls = nil
	uninst, err := Uninstall(context.Background(), opts)
	if err != nil {
		t.Fatalf("taskschd Uninstall: %v", err)
	}
	if !uninst.Changed {
		t.Fatalf("expected Uninstall Changed=true")
	}
	if len(calls) != 2 ||
		!reflect.DeepEqual(calls[0], recordedCall{"schtasks.exe", []string{"/End", "/TN", WindowsTaskName}}) ||
		!reflect.DeepEqual(calls[1], recordedCall{"schtasks.exe", []string{"/Delete", "/TN", WindowsTaskName, "/F"}}) {
		t.Fatalf("unexpected schtasks uninstall calls: %+v", calls)
	}
}

func TestExecOutputRedaction(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	manifestDir := t.TempDir()
	fakeTok := "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz123456"
	_, err := Install(context.Background(), Options{
		TargetOS:    "linux",
		HomeDir:     home,
		ManifestDir: manifestDir,
		Spec: ServiceSpec{
			BinaryPath: "/usr/local/bin/opskit",
		},
		Exec: func(context.Context, string, ...string) ([]byte, error) {
			return []byte("failed with token=" + fakeTok), errors.New("boom")
		},
	})
	if err == nil {
		t.Fatal("expected error from failing exec")
	}
	if strings.Contains(err.Error(), fakeTok) {
		t.Fatalf("expected secret token to be redacted in error: %v", err)
	}
	if !strings.Contains(err.Error(), "[REDACTED_TOKEN]") {
		t.Fatalf("expected [REDACTED_TOKEN] placeholder in error: %v", err)
	}
}

func TestServiceRestartCrossOSAndInspectManifestBinaryPath(t *testing.T) {
	t.Parallel()

	t.Run("not_installed_returns_ErrServiceNotInstalled", func(t *testing.T) {
		for _, targetOS := range []string{"darwin", "linux", "windows"} {
			home := t.TempDir()
			manifestDir := t.TempDir()
			var calls []recordedCall
			_, err := Restart(context.Background(), Options{
				TargetOS:    targetOS,
				HomeDir:     home,
				ManifestDir: manifestDir,
				Exec: func(_ context.Context, name string, args ...string) ([]byte, error) {
					calls = append(calls, recordedCall{name: name, args: append([]string(nil), args...)})
					return nil, errors.New("not found")
				},
			})
			if !errors.Is(err, ErrServiceNotInstalled) {
				t.Fatalf("targetOS=%s: expected ErrServiceNotInstalled, got %v", targetOS, err)
			}
			if len(calls) != 0 {
				t.Fatalf("targetOS=%s: expected 0 exec calls when manifest missing, got %+v", targetOS, calls)
			}
		}
	})

	t.Run("dry_run_executes_zero_commands", func(t *testing.T) {
		for _, tc := range []struct {
			osName string
			file   string
			body   string
		}{
			{"darwin", LaunchdLabel + ".plist", "<plist><dict></dict></plist>"},
			{"linux", SystemdUnitName, "[Service]\nExecStart=/usr/local/bin/opskit daemon run\n"},
			{"windows", WindowsTaskName + ".xml", "<Task><Actions><Exec><Command>C:\\bin\\opskit.exe</Command></Exec></Actions></Task>"},
		} {
			home := t.TempDir()
			manifestDir := t.TempDir()
			if err := os.WriteFile(filepath.Join(manifestDir, tc.file), []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}
			var calls []recordedCall
			rep, err := Restart(context.Background(), Options{
				TargetOS:    tc.osName,
				HomeDir:     home,
				ManifestDir: manifestDir,
				DryRun:      true,
				Exec: func(_ context.Context, name string, args ...string) ([]byte, error) {
					calls = append(calls, recordedCall{name: name, args: append([]string(nil), args...)})
					return nil, nil
				},
			})
			if err != nil {
				t.Fatalf("%s dry-run Restart failed: %v", tc.osName, err)
			}
			if !rep.DryRun || rep.Changed || len(calls) != 0 {
				t.Fatalf("%s dry-run Restart executed commands or mutated: rep=%+v calls=%+v", tc.osName, rep, calls)
			}
		}
	})

	t.Run("launchd_loaded_kickstart_vs_unloaded_bootstrap", func(t *testing.T) {
		home := t.TempDir()
		manifestDir := t.TempDir()
		plist := filepath.Join(manifestDir, LaunchdLabel+".plist")
		if err := os.WriteFile(plist, []byte("<plist><dict></dict></plist>"), 0o644); err != nil {
			t.Fatal(err)
		}

		// Loaded -> kickstart -k
		var calls []recordedCall
		rep, err := Restart(context.Background(), Options{
			TargetOS:    "darwin",
			HomeDir:     home,
			ManifestDir: manifestDir,
			UID:         501,
			Exec: func(_ context.Context, name string, args ...string) ([]byte, error) {
				calls = append(calls, recordedCall{name: name, args: append([]string(nil), args...)})
				return []byte("state = running"), nil
			},
		})
		if err != nil || !rep.Changed {
			t.Fatalf("launchd loaded Restart failed: rep=%+v err=%v", rep, err)
		}
		if len(calls) != 2 ||
			!reflect.DeepEqual(calls[0], recordedCall{"launchctl", []string{"print", "gui/501/" + LaunchdLabel}}) ||
			!reflect.DeepEqual(calls[1], recordedCall{"launchctl", []string{"kickstart", "-k", "gui/501/" + LaunchdLabel}}) {
			t.Fatalf("unexpected launchd loaded restart calls: %+v", calls)
		}

		// Unloaded plist on disk -> bootstrap fallback
		calls = nil
		rep2, err := Restart(context.Background(), Options{
			TargetOS:    "darwin",
			HomeDir:     home,
			ManifestDir: manifestDir,
			UID:         501,
			Exec: func(_ context.Context, name string, args ...string) ([]byte, error) {
				calls = append(calls, recordedCall{name: name, args: append([]string(nil), args...)})
				if len(args) > 0 && args[0] == "print" {
					return []byte("Could not find service"), errors.New("exit 113")
				}
				return nil, nil
			},
		})
		if err != nil || !rep2.Changed {
			t.Fatalf("launchd unloaded Restart failed: rep=%+v err=%v", rep2, err)
		}
		if len(calls) != 2 ||
			!reflect.DeepEqual(calls[1], recordedCall{"launchctl", []string{"bootstrap", "gui/501", plist}}) {
			t.Fatalf("unexpected launchd unloaded restart calls: %+v", calls)
		}
	})

	t.Run("linux_systemd_restart", func(t *testing.T) {
		home := t.TempDir()
		manifestDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(manifestDir, SystemdUnitName), []byte("[Service]\nExecStart=/usr/bin/opskit daemon run\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		var calls []recordedCall
		rep, err := Restart(context.Background(), Options{
			TargetOS:    "linux",
			HomeDir:     home,
			ManifestDir: manifestDir,
			Exec: func(_ context.Context, name string, args ...string) ([]byte, error) {
				calls = append(calls, recordedCall{name: name, args: append([]string(nil), args...)})
				return nil, nil
			},
		})
		if err != nil || !rep.Changed {
			t.Fatalf("linux Restart failed: rep=%+v err=%v", rep, err)
		}
		if len(calls) != 1 || !reflect.DeepEqual(calls[0], recordedCall{"systemctl", []string{"--user", "restart", SystemdUnitName}}) {
			t.Fatalf("unexpected systemd restart calls: %+v", calls)
		}
	})

	t.Run("windows_taskschd_missing_task_despite_xml_and_stop_poll_retry", func(t *testing.T) {
		home := t.TempDir()
		manifestDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(manifestDir, WindowsTaskName+".xml"), []byte("<Task/>"), 0o600); err != nil {
			t.Fatal(err)
		}

		// Task deleted from Task Scheduler despite XML file existing -> ErrServiceNotInstalled.
		_, err := Restart(context.Background(), Options{
			TargetOS:     "windows",
			HomeDir:      home,
			ManifestDir:  manifestDir,
			PollInterval: time.Millisecond,
			Exec: func(_ context.Context, _ string, _ ...string) ([]byte, error) {
				return []byte("ERROR: The system cannot find the file specified."), errors.New("exit 1")
			},
		})
		if !errors.Is(err, ErrServiceNotInstalled) {
			t.Fatalf("expected ErrServiceNotInstalled when /Query fails despite XML, got %v", err)
		}

		// Access denied on /Query must NOT be mapped to ErrServiceNotInstalled.
		_, err = Restart(context.Background(), Options{
			TargetOS:     "windows",
			HomeDir:      home,
			ManifestDir:  manifestDir,
			PollInterval: time.Millisecond,
			Exec: func(_ context.Context, _ string, _ ...string) ([]byte, error) {
				return []byte("ERROR: Access is denied."), errors.New("exit 1")
			},
		})
		if err == nil || errors.Is(err, ErrServiceNotInstalled) {
			t.Fatalf("expected non-not-found error not to map to ErrServiceNotInstalled, got %v", err)
		}

		// Stop-poll exhaustion returns explicit error without calling /Run.
		runCalled := false
		_, err = Restart(context.Background(), Options{
			TargetOS:     "windows",
			HomeDir:      home,
			ManifestDir:  manifestDir,
			PollInterval: time.Millisecond,
			Exec: func(_ context.Context, _ string, args ...string) ([]byte, error) {
				if len(args) > 0 && args[0] == "/Query" {
					return []byte("TaskName: \\opskit-daemon\r\nStatus:   Running\r\n"), nil
				}
				if len(args) > 0 && args[0] == "/Run" {
					runCalled = true
				}
				return nil, nil
			},
		})
		if err == nil || runCalled {
			t.Fatalf("expected stop-poll timeout error without /Run, got err=%v runCalled=%t", err, runCalled)
		}

		// Exit-0 /Run with "already running" (IgnoreNew) retries and fails if persistent.
		runZeroCount := 0
		_, err = Restart(context.Background(), Options{
			TargetOS:     "windows",
			HomeDir:      home,
			ManifestDir:  manifestDir,
			PollInterval: time.Millisecond,
			Exec: func(_ context.Context, _ string, args ...string) ([]byte, error) {
				if len(args) > 0 && args[0] == "/Query" {
					return []byte("TaskName: \\opskit-daemon\r\nStatus:   Ready\r\n"), nil
				}
				if len(args) > 0 && args[0] == "/Run" {
					runZeroCount++
					return []byte("WARNING: The task is already running (IgnoreNew)."), nil
				}
				return nil, nil
			},
		})
		if err == nil || runZeroCount != 3 {
			t.Fatalf("expected exit-0 IgnoreNew to retry 3 times and error, got err=%v attempts=%d", err, runZeroCount)
		}

		// /End not-running tolerance + stop-poll + IgnoreNew /Run retry.
		queryCount := 0
		runCount := 0
		var calls []recordedCall
		rep, err := Restart(context.Background(), Options{
			TargetOS:     "windows",
			HomeDir:      home,
			ManifestDir:  manifestDir,
			PollInterval: time.Millisecond,
			Exec: func(_ context.Context, name string, args ...string) ([]byte, error) {
				calls = append(calls, recordedCall{name: name, args: append([]string(nil), args...)})
				if len(args) > 0 && args[0] == "/Query" {
					queryCount++
					if queryCount <= 2 {
						return []byte("TaskName: \\opskit-daemon\r\nStatus:   Running\r\n"), nil
					}
					return []byte("TaskName: \\opskit-daemon\r\nStatus:   Ready\r\n"), nil
				}
				if len(args) > 0 && args[0] == "/End" {
					return []byte("WARNING: The task is not currently running."), errors.New("exit 1")
				}
				if len(args) > 0 && args[0] == "/Run" {
					runCount++
					if runCount == 1 {
						return []byte("WARNING: Task already running (IgnoreNew)"), errors.New("exit 1")
					}
					return []byte("SUCCESS"), nil
				}
				return nil, nil
			},
		})
		if err != nil || !rep.Changed {
			t.Fatalf("windows Restart failed: rep=%+v err=%v calls=%+v", rep, err, calls)
		}
		if queryCount != 3 || runCount != 2 {
			t.Fatalf("expected 3 /Query polls and 2 /Run attempts, got query=%d run=%d", queryCount, runCount)
		}
	})

	t.Run("windows_taskschd_waits_for_the_daemon_lock_before_run", func(t *testing.T) {
		home := t.TempDir()
		manifestDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(manifestDir, WindowsTaskName+".xml"), []byte("<Task/>"), 0o600); err != nil {
			t.Fatal(err)
		}
		// /End leaves the task Ready at once, but the stopped daemon keeps the lock for a few polls.
		lockPolls := 0
		lockHeldAtRun := false
		runCalled := false
		opts := Options{
			TargetOS:     "windows",
			HomeDir:      home,
			ManifestDir:  manifestDir,
			PollInterval: time.Millisecond,
			DaemonLockHeld: func() bool {
				lockPolls++
				return lockPolls <= 3
			},
			Exec: func(_ context.Context, _ string, args ...string) ([]byte, error) {
				switch {
				case args[0] == "/Query":
					return []byte("TaskName: \\opskit-daemon\r\nStatus:   Ready\r\n"), nil
				case args[0] == "/Run":
					runCalled = true
					lockHeldAtRun = lockPolls <= 3
				}
				return nil, nil
			},
		}
		rep, err := Restart(context.Background(), opts)
		if err != nil || !rep.Changed || !runCalled {
			t.Fatalf("Restart = %+v, %v (run called %t)", rep, err, runCalled)
		}
		if lockHeldAtRun || lockPolls != 4 {
			t.Fatalf("/Run started while the lock was held or without waiting: lockHeldAtRun=%t polls=%d", lockHeldAtRun, lockPolls)
		}

		// A lock that never frees is an error naming the next step, and /Run is never issued.
		runCalled = false
		opts.DaemonLockHeld = func() bool { return true }
		_, err = Restart(context.Background(), opts)
		if err == nil || runCalled || !strings.Contains(err.Error(), "daemon.lock is still held") || !strings.Contains(err.Error(), "opskit daemon restart") {
			t.Fatalf("expected a lock-held error and no /Run, got err=%v runCalled=%t", err, runCalled)
		}
	})

	t.Run("inspect_manifest_binary_path_all_os", func(t *testing.T) {
		home := t.TempDir()

		// macOS plist
		darwinDir := t.TempDir()
		plist, err := RenderLaunchdPlist(ServiceSpec{
			BinaryPath: "/Users/example/bin with spaces/opskit",
			DataDir:    filepath.Join(home, "data"),
			HomeDir:    home,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(darwinDir, LaunchdLabel+".plist"), []byte(plist), 0o644); err != nil {
			t.Fatal(err)
		}
		_, dBin, dInst, err := InspectManifestBinaryPath(Options{TargetOS: "darwin", ManifestDir: darwinDir})
		if err != nil || !dInst || dBin != "/Users/example/bin with spaces/opskit" {
			t.Fatalf("darwin InspectManifestBinaryPath = (%q, %t, %v)", dBin, dInst, err)
		}

		// Linux systemd unit (quoted path with spaces)
		linuxDir := t.TempDir()
		unit, err := RenderSystemdUnit(ServiceSpec{
			BinaryPath: "/home/example/my bin/opskit",
			DataDir:    filepath.Join(home, "data"),
			HomeDir:    home,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(linuxDir, SystemdUnitName), []byte(unit), 0o644); err != nil {
			t.Fatal(err)
		}
		_, lBin, lInst, err := InspectManifestBinaryPath(Options{TargetOS: "linux", ManifestDir: linuxDir})
		if err != nil || !lInst || lBin != "/home/example/my bin/opskit" {
			t.Fatalf("linux InspectManifestBinaryPath = (%q, %t, %v)", lBin, lInst, err)
		}

		// Linux systemd unit with ExecStart= empty reset line followed by real ExecStart=
		linuxResetDir := t.TempDir()
		resetUnit := "[Service]\nExecStart=/old/opskit\nExecStart=\nExecStart=/opt/opskit/bin/opskit daemon run\n"
		if err := os.WriteFile(filepath.Join(linuxResetDir, SystemdUnitName), []byte(resetUnit), 0o644); err != nil {
			t.Fatal(err)
		}
		_, rBin, rInst, err := InspectManifestBinaryPath(Options{TargetOS: "linux", ManifestDir: linuxResetDir})
		if err != nil || !rInst || rBin != "/opt/opskit/bin/opskit" {
			t.Fatalf("linux reset InspectManifestBinaryPath = (%q, %t, %v)", rBin, rInst, err)
		}

		// Windows Task Scheduler XML (UTF-16LE encoded as written by Install, plus legacy UTF-8)
		winDir := t.TempDir()
		taskXML, err := RenderTaskSchedulerXML(ServiceSpec{
			BinaryPath: `C:\Users\example\AppData\Local\ops-kit\opskit.exe`,
			DataDir:    `C:\Users\example\AppData\Local\ops-kit`,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(winDir, WindowsTaskName+".xml"), encodeTaskSchedulerXMLBytes(taskXML), 0o600); err != nil {
			t.Fatal(err)
		}
		_, wBin, wInst, err := InspectManifestBinaryPath(Options{TargetOS: "windows", ManifestDir: winDir})
		if err != nil || !wInst || wBin != `C:\Users\example\AppData\Local\ops-kit\opskit.exe` {
			t.Fatalf("windows InspectManifestBinaryPath (UTF-16LE) = (%q, %t, %v)", wBin, wInst, err)
		}
		legacyWinDir := t.TempDir()
		legacyXML := strings.Replace(taskXML, `encoding="UTF-16"`, `encoding="UTF-8"`, 1)
		if err := os.WriteFile(filepath.Join(legacyWinDir, WindowsTaskName+".xml"), []byte(legacyXML), 0o600); err != nil {
			t.Fatal(err)
		}
		_, lwBin, lwInst, err := InspectManifestBinaryPath(Options{TargetOS: "windows", ManifestDir: legacyWinDir})
		if err != nil || !lwInst || lwBin != `C:\Users\example\AppData\Local\ops-kit\opskit.exe` {
			t.Fatalf("windows InspectManifestBinaryPath (legacy UTF-8) = (%q, %t, %v)", lwBin, lwInst, err)
		}
	})
}

// TestTaskSchedulerInstallNamesTheUser: a logon trigger that names no user fires
// at any user's logon, and Task Scheduler lets only an administrator register
// that ("Access is denied" otherwise). The task names the installing user in
// its trigger and its principal.
func TestTaskSchedulerInstallNamesTheUser(t *testing.T) {
	t.Parallel()
	const sid = "S-1-5-21-1000000001-1000000002-1000000003-1001"
	out, err := RenderTaskSchedulerXML(ServiceSpec{BinaryPath: `C:\bin\opskit.exe`, WindowsUserID: sid})
	if err != nil {
		t.Fatal(err)
	}
	var doc taskDocument
	if err := xml.Unmarshal(decodeTaskSchedulerXMLBytes([]byte(out)), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Triggers.LogonTrigger.UserID != sid || doc.Principals.Principal.UserID != sid {
		t.Fatalf("trigger user %q, principal user %q; want %q in both:\n%s", doc.Triggers.LogonTrigger.UserID, doc.Principals.Principal.UserID, sid, out)
	}
	dir := t.TempDir()
	for _, tc := range []struct {
		body    string
		anyUser bool
	}{{out, false}, {strings.Replace(strings.Replace(out, "<UserId>"+sid+"</UserId>", "", -1), "\n      \n", "\n", -1), true}} {
		if err := os.WriteFile(filepath.Join(dir, WindowsTaskName+".xml"), encodeTaskSchedulerXMLBytes(tc.body), 0o600); err != nil {
			t.Fatal(err)
		}
		if info, err := InspectManifest(Options{TargetOS: "windows", ManifestDir: dir}); err != nil || info.TaskForAnyUser != tc.anyUser {
			t.Fatalf("InspectManifest = %+v, %v; want TaskForAnyUser=%t", info, err, tc.anyUser)
		}
	}

	// On Windows, install fills in the current user's SID by itself.
	if runtime.GOOS == "windows" {
		rep, err := Install(context.Background(), Options{TargetOS: "windows", DryRun: true, HomeDir: t.TempDir(), ManifestDir: t.TempDir(), Spec: ServiceSpec{BinaryPath: `C:\bin\opskit.exe`, DataDir: `C:\data`}})
		mine, sidErr := currentUserSID()
		if err != nil || sidErr != nil || mine == "" || strings.Count(rep.ManifestContent, "<UserId>"+mine+"</UserId>") != 2 {
			t.Fatalf("install must name the current user in trigger and principal: err=%v sidErr=%v", err, sidErr)
		}
	}
}

// TestTaskSchedulerInstallFailedCreateKeepsState: when Task Scheduler refuses the
// new task, the copy in the data directory must still describe the task that
// is registered, so status, doctor and the staleness check stay true; install
// fails and starts nothing.
func TestTaskSchedulerInstallFailedCreateKeepsState(t *testing.T) {
	t.Parallel()
	const bin = `C:\Users\example\bin\opskit.exe`
	oldTask := strings.Replace(strings.Replace(mustRenderTask(t, ServiceSpec{BinaryPath: bin}),
		"<Command>%SystemRoot%\\System32\\conhost.exe</Command>", "<Command>"+bin+"</Command>", 1),
		"--headless &#34;"+bin+"&#34; ", "", 1)
	for _, prior := range []string{"", oldTask} {
		manifestDir := t.TempDir()
		manifestPath := filepath.Join(manifestDir, WindowsTaskName+".xml")
		if prior != "" {
			if err := os.WriteFile(manifestPath, encodeTaskSchedulerXMLBytes(prior), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		var ran []string
		failCreate := func(_ context.Context, _ string, args ...string) ([]byte, error) {
			ran = append(ran, args[0])
			if args[0] == "/Create" {
				return []byte("ERROR: Access is denied."), errors.New("exit status 1")
			}
			return []byte("SUCCESS"), nil
		}
		_, err := Install(context.Background(), Options{TargetOS: "windows", HomeDir: t.TempDir(), ManifestDir: manifestDir, Exec: failCreate,
			Spec: ServiceSpec{BinaryPath: bin, DataDir: `C:\data`, WindowsUserID: "S-1-5-21-1-2-3-1001"}})
		if err == nil || !strings.Contains(err.Error(), "Access is denied") || !strings.Contains(err.Error(), "schtasks /Delete /TN "+WindowsTaskName) {
			t.Fatalf("prior=%t: want the refusal and the remedy in the error, got %v", prior != "", err)
		}
		if strings.Join(ran, ",") != "/Create" {
			t.Fatalf("prior=%t: after a refused create nothing may run, ran %v", prior != "", ran)
		}
		if _, err := os.Stat(manifestPath + ".new"); !os.IsNotExist(err) {
			t.Fatalf("prior=%t: the pending file must be removed, stat err=%v", prior != "", err)
		}
		info, err := InspectManifest(Options{TargetOS: "windows", ManifestDir: manifestDir})
		if err != nil {
			t.Fatal(err)
		}
		if prior == "" {
			if info.Installed {
				t.Fatalf("no task was registered, but a task file exists: %+v", info)
			}
			continue
		}
		if !info.Installed || !info.OpensConsoleWindow || info.DataDir != "" {
			t.Fatalf("the copy must still describe the old registered task, got %+v", info)
		}
	}
}

func mustRenderTask(t *testing.T, spec ServiceSpec) string {
	t.Helper()
	out, err := RenderTaskSchedulerXML(spec)
	if err != nil {
		t.Fatal(err)
	}
	return out
}
