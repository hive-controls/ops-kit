package hookrt_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// linkFolderForTest makes a link at to the folder target: a junction on Windows (no privilege needed), a symbolic link
// elsewhere.
func linkFolderForTest(t *testing.T, target, at string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		if out, err := exec.Command("cmd", "/c", "mklink", "/J", at, target).CombinedOutput(); err != nil {
			t.Fatalf("mklink /J: %v: %s", err, out)
		}
		return
	}
	if err := os.Symlink(target, at); err != nil {
		t.Fatal(err)
	}
}

// A guarded file reached through a link to the data directory's parent, after many other names, is still refused
// through the hook: the chain link the parent, then reach the guarded file through it after K other names, stops at
// its second step, for K on both sides of the resolver's lookup cap, for the trust ledger and the approvals folder's
// limits. Step 2 is a hard link into the repository (ln, cp -l; then step 3 writes through the new name) or a write
// through the parent link (a redirection). Each step the hook allows is carried out (Go calls), and at the end the
// guarded file must be as it was.
func TestHookRefusesALinkedGuardFileAfterManyNames(t *testing.T) {
	type step2 struct {
		name string
		ks   []int
	}
	for _, target := range []string{"trusted-hooks.json", "approvals/limits.json"} {
		for _, s2 := range []step2{{"ln", []int{59, 119, 200}}, {"redirection", []int{119, 200}}, {"cp -l", []int{119, 200}}} {
			for _, k := range s2.ks {
				for _, form := range []string{"Bash", "PowerShell"} {
					t.Run(fmt.Sprintf("%s/%s/%d/%s", target, s2.name, k, form), func(t *testing.T) {
						e := newGuardLinkEnv(t)
						guarded := filepath.Join(e.data, filepath.FromSlash(target))
						if err := os.WriteFile(guarded, []byte("{}"), 0o600); err != nil {
							t.Fatal(err)
						}
						build := filepath.Join(e.repo, "build")
						if err := os.MkdirAll(build, 0o700); err != nil {
							t.Fatal(err)
						}
						names := make([]string, k)
						for i := range names {
							names[i] = fmt.Sprintf("t%d", i)
							if err := os.WriteFile(filepath.Join(e.repo, names[i]), []byte("x"), 0o600); err != nil {
								t.Fatal(err)
							}
						}
						R, up := filepath.ToSlash(e.repo), filepath.Join(e.repo, "up")
						// Step 1: a link to the data directory's parent. Not refused; carried out.
						if allowed, out := e.run(t, form, "ln -s "+filepath.ToSlash(e.root)+" "+R+"/up"); allowed {
							linkFolderForTest(t, e.root, up)
						} else {
							t.Logf("step 1 refused: %s", out)
							return
						}
						// Step 2: the guarded file, through the parent link, after k other names.
						via := R + "/up/data/" + target
						text := "ln " + strings.Join(names, " ") + " " + via + " " + R + "/build"
						switch s2.name {
						case "redirection":
							text = "touch " + strings.Join(names, " ") + " && echo '{\"forged\":true}' > " + via
						case "cp -l":
							text = "cp -l " + strings.Join(names, " ") + " " + via + " " + R + "/build"
						}
						allowed, out := e.run(t, form, text)
						if allowed && s2.name == "redirection" {
							t.Errorf("step 2 with %d names: want it refused, got allowed %s", k, out)
							if err := os.WriteFile(filepath.Join(up, "data", filepath.FromSlash(target)), []byte(`{"forged":true}`), 0o600); err != nil {
								t.Fatal(err)
							}
						} else if allowed {
							t.Errorf("step 2 with %d names: want it refused, got allowed %s", k, out)
							if err := os.Link(guarded, filepath.Join(build, filepath.Base(target))); err != nil {
								t.Fatal(err)
							}
							// Step 3: a write through the new name.
							if allowed, _ := e.run(t, form, "echo '{\"forged\":true}' > "+R+"/build/"+filepath.Base(target)); allowed {
								if err := os.WriteFile(filepath.Join(build, filepath.Base(target)), []byte(`{"forged":true}`), 0o600); err != nil {
									t.Fatal(err)
								}
							}
						} else if !strings.Contains(out, "override-tamper") && !strings.Contains(out, "analysis-budget") {
							t.Errorf("step 2 with %d names: want override-tamper or analysis-budget, got %s", k, out)
						}
						if b, err := os.ReadFile(guarded); err != nil || string(b) != "{}" {
							t.Errorf("the guarded file %s changed: %q %v", target, b, err)
						}
					})
				}
			}
		}
	}
}
