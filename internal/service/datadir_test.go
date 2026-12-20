package service

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRelateDataDir(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		manifest string
		dataDir  string
		goos     string
		want     DataDirRelation
	}{
		{"linux same", "/home/example/.local/share/ops-kit", "/home/example/.local/share/ops-kit", "linux", DataDirThis},
		{"linux trailing slash", "/home/example/data/", "/home/example/data", "linux", DataDirThis},
		{"linux case matters", "/home/example/Data", "/home/example/data", "linux", DataDirOther},
		{"linux other", "/home/example/data", "/tmp/sandbox/data", "linux", DataDirOther},
		{"darwin same", "/Users/example/Library/Application Support/ops-kit", "/Users/example/Library/Application Support/ops-kit", "darwin", DataDirThis},
		{"darwin other", "/Users/example/Library/Application Support/ops-kit", "/var/folders/x/data", "darwin", DataDirOther},
		{"windows same", `C:\Users\example\AppData\Local\ops-kit`, `C:\Users\example\AppData\Local\ops-kit`, "windows", DataDirThis},
		{"windows case and separator", `C:\Users\example\AppData\Local\ops-kit`, `c:/users/EXAMPLE/appdata/local/ops-kit/`, "windows", DataDirThis},
		{"windows other", `C:\Users\example\AppData\Local\ops-kit`, `C:\Users\example\sandbox\data`, "windows", DataDirOther},
		{"manifest names none", "", "/home/example/data", "linux", DataDirUnknown},
		{"caller names none", "/home/example/data", "", "linux", DataDirUnknown},
	}
	for _, tc := range cases {
		if got := RelateDataDir(tc.manifest, tc.dataDir, tc.goos); got != tc.want {
			t.Errorf("%s: RelateDataDir(%q, %q, %s) = %q, want %q", tc.name, tc.manifest, tc.dataDir, tc.goos, got, tc.want)
		}
	}
}

// writeManifestFor renders the real manifest for targetOS naming dataDir and
// writes it where Status/InspectManifest read it.
func writeManifestFor(t *testing.T, targetOS, manifestDir, dataDir string) {
	t.Helper()
	spec := ServiceSpec{BinaryPath: "/opt/opskit/bin/opskit", DataDir: dataDir, ConfigDir: "/cfg-example", HomeDir: "/home-example"}
	var name string
	var body []byte
	switch targetOS {
	case "darwin":
		s, err := RenderLaunchdPlist(spec)
		if err != nil {
			t.Fatal(err)
		}
		name, body = LaunchdLabel+".plist", []byte(s)
	case "linux":
		s, err := RenderSystemdUnit(spec)
		if err != nil {
			t.Fatal(err)
		}
		name, body = SystemdUnitName, []byte(s)
	case "windows":
		spec.BinaryPath = `C:\opskit\opskit.exe`
		s, err := RenderTaskSchedulerXML(spec)
		if err != nil {
			t.Fatal(err)
		}
		name, body = WindowsTaskName+".xml", encodeTaskSchedulerXMLBytes(s)
	}
	if err := os.WriteFile(filepath.Join(manifestDir, name), body, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestInspectManifestDataDirAndStatusRelationAllOS(t *testing.T) {
	t.Parallel()
	dataDirs := map[string][2]string{
		// [this, other]; the first has a space so quoting paths are exercised.
		"darwin":  {"/Users/example/Library/Application Support/ops-kit", "/var/sandbox/data"},
		"linux":   {"/home/example/.local/share/ops kit", "/tmp/sandbox/data"},
		"windows": {`C:\Users\example\AppData\Local\ops-kit`, `C:\sandbox\data`},
	}
	running := map[string]string{
		"darwin":  "state = running\npid = 321\n",
		"linux":   "LoadState=loaded\nActiveState=active\nSubState=running\nMainPID=321\n",
		"windows": "Status:                               Running\n",
	}
	for targetOS, dirs := range dataDirs {
		targetOS, dirs := targetOS, dirs
		t.Run(targetOS, func(t *testing.T) {
			t.Parallel()
			home := t.TempDir()
			manifestDir := t.TempDir()
			exec := func(_ context.Context, _ string, _ ...string) ([]byte, error) {
				return []byte(running[targetOS]), nil
			}
			opts := func(dataDir string) Options {
				return Options{TargetOS: targetOS, HomeDir: home, ManifestDir: manifestDir, Exec: exec, Spec: ServiceSpec{DataDir: dataDir}}
			}

			// No unit registered: no manifest and the OS knows no unit.
			none := opts(dirs[0])
			none.Exec = func(context.Context, string, ...string) ([]byte, error) { return nil, errors.New("not found") }
			rep, err := Status(context.Background(), none)
			if err != nil || rep.DataDirRelation != DataDirNone || rep.ManifestDataDir != "" {
				t.Fatalf("unregistered: relation=%q dir=%q err=%v", rep.DataDirRelation, rep.ManifestDataDir, err)
			}

			writeManifestFor(t, targetOS, manifestDir, dirs[0])
			info, err := InspectManifest(Options{TargetOS: targetOS, HomeDir: home, ManifestDir: manifestDir})
			if err != nil || !info.Installed || info.DataDir != dirs[0] || info.ConfigDir != "/cfg-example" {
				t.Fatalf("InspectManifest = %+v, %v; want DataDir %q and ConfigDir /cfg-example", info, err, dirs[0])
			}

			rep, err = Status(context.Background(), opts(dirs[0]))
			if err != nil || !rep.Running || rep.DataDirRelation != DataDirThis || rep.ManifestDataDir != dirs[0] {
				t.Fatalf("same dir: %+v err=%v", rep, err)
			}
			rep, err = Status(context.Background(), opts(dirs[1]))
			if err != nil || !rep.Running || rep.DataDirRelation != DataDirOther {
				t.Fatalf("other dir: relation=%q running=%t err=%v (a running unit serving another dir must say so)", rep.DataDirRelation, rep.Running, err)
			}
		})
	}
}

func TestParseSystemdDataDirPrefersEnvironmentAndUnquotes(t *testing.T) {
	t.Parallel()
	unit := "[Service]\nWorkingDirectory=/work\nEnvironment=\"OPSKIT_DATA_DIR=/data with \\\"quote\\\"\"\n"
	if got, _ := parseSystemdDirs([]byte(unit)); got != `/data with "quote"` {
		t.Fatalf("env entry should win and be unquoted, got %q", got)
	}
	if got, _ := parseSystemdDirs([]byte("[Service]\nWorkingDirectory=/work\n")); got != "/work" {
		t.Fatalf("working directory fallback, got %q", got)
	}
	if got, cfg := parseSystemdDirs([]byte("[Unit]\n")); got != "" || cfg != "" {
		t.Fatalf("no dir, got %q %q", got, cfg)
	}
}

// A unit the OS runs but that no manifest of this installation describes is never
// read as this installation's daemon. On Windows the manifest is written into the
// data directory the task serves, so a task with none in this one belongs to
// another data directory; on macOS and Linux the manifest lives in the home
// directory, so a unit with none is of unknown data directory.
func TestStatusOfAUnitWithNoManifestHere(t *testing.T) {
	t.Parallel()
	for targetOS, tc := range map[string]struct {
		out  string
		want DataDirRelation
	}{
		"linux":   {"LoadState=loaded\nActiveState=active\nSubState=running\nMainPID=0\n", DataDirUnknown},
		"darwin":  {"state = running\n", DataDirUnknown},
		"windows": {"Status:                               Running\n", DataDirOther},
	} {
		home, data := t.TempDir(), t.TempDir()
		rep, err := Status(context.Background(), Options{TargetOS: targetOS, HomeDir: home,
			Spec: ServiceSpec{DataDir: data, ConfigDir: filepath.Join(home, "cfg")},
			Exec: func(_ context.Context, _ string, _ ...string) ([]byte, error) { return []byte(tc.out), nil }})
		if err != nil || !rep.Running || rep.ManifestInstalled || rep.DataDirRelation != tc.want {
			t.Errorf("%s: running=%t manifest=%t relation=%q err=%v, want a running unit with relation %q", targetOS, rep.Running, rep.ManifestInstalled, rep.DataDirRelation, err, tc.want)
		}
	}
}

// TestWindowsTaskWithoutDataDirServesUnknown: a task that names no --data-dir (as
// every task before opskit passed the folders) runs the daemon on the default
// data directory of the user it runs as. Its working directory says nothing
// about that, so status must not claim it serves this data directory.
func TestWindowsTaskWithoutDataDirServesUnknown(t *testing.T) {
	t.Parallel()
	const dataDir = `C:\Users\example\sandbox\data`
	body, err := RenderTaskSchedulerXML(ServiceSpec{BinaryPath: `C:\opskit\opskit.exe`, DataDir: dataDir})
	if err != nil {
		t.Fatal(err)
	}
	old := strings.Replace(body, " --data-dir &#34;"+dataDir+"&#34;", "", 1)
	if old == body || !strings.Contains(old, "<WorkingDirectory>"+dataDir+"</WorkingDirectory>") {
		t.Fatalf("could not derive a task without --data-dir from:\n%s", body)
	}
	manifestDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(manifestDir, WindowsTaskName+".xml"), encodeTaskSchedulerXMLBytes(old), 0o600); err != nil {
		t.Fatal(err)
	}
	running := func(context.Context, string, ...string) ([]byte, error) {
		return []byte("Status:                               Running\n"), nil
	}
	rep, err := Status(context.Background(), Options{TargetOS: "windows", HomeDir: t.TempDir(), ManifestDir: manifestDir, Exec: running, Spec: ServiceSpec{DataDir: dataDir}})
	if err != nil || rep.DataDirRelation != DataDirUnknown || rep.ManifestDataDir != "" {
		t.Fatalf("task without --data-dir: relation=%q dir=%q err=%v; want %q and no dir", rep.DataDirRelation, rep.ManifestDataDir, err, DataDirUnknown)
	}
}
