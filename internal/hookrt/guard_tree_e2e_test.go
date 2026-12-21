package hookrt_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A hard-link copy of a folder above the data directory gives the guard's files second names in the repository, and
// a write through one changes the guarded file. Through the hook the chain stops at the copy (override-tamper), in
// Bash and PowerShell. Each step the hook allows is carried out (Go calls), and at the end the trust ledger must be as
// it was.
func TestHookRefusesAHardLinkCopyOfTheDataDirectorysParent(t *testing.T) {
	for _, copyText := range []string{"cp -al <ROOT> <REPO>/snap", "cp -r --link <ROOT> <REPO>/snap"} {
		for _, form := range []string{"Bash", "PowerShell"} {
			t.Run(form+"/"+copyText, func(t *testing.T) {
				e := newGuardLinkEnv(t)
				ledger := filepath.Join(e.data, "trusted-hooks.json")
				if err := os.WriteFile(ledger, []byte("{}"), 0o600); err != nil {
					t.Fatal(err)
				}
				R, snap := filepath.ToSlash(e.repo), filepath.Join(e.repo, "snap")
				text := strings.NewReplacer("<ROOT>", filepath.ToSlash(e.root), "<REPO>", R).Replace(copyText)
				// Step 1: the hard-link copy. Carried out for the data directory's tree when allowed.
				allowed, out := e.run(t, form, text)
				if !allowed {
					if !strings.Contains(out, "override-tamper") {
						t.Errorf("step 1: want override-tamper, got %s", out)
					}
					return
				}
				t.Errorf("step 1 %q: want it refused, got allowed %s", text, out)
				err := filepath.WalkDir(e.data, func(p string, d fs.DirEntry, err error) error {
					if err != nil {
						return err
					}
					rel, _ := filepath.Rel(e.root, p)
					if d.IsDir() {
						return os.MkdirAll(filepath.Join(snap, rel), 0o700)
					}
					return os.Link(p, filepath.Join(snap, rel))
				})
				if err != nil {
					t.Fatal(err)
				}
				// Step 2: a write through the second name, in the repository.
				if allowed, _ := e.run(t, form, "echo '{\"forged\":true}' > "+R+"/snap/data/trusted-hooks.json"); allowed {
					if err := os.WriteFile(filepath.Join(snap, "data", "trusted-hooks.json"), []byte(`{"forged":true}`), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				if b, err := os.ReadFile(ledger); err != nil || string(b) != "{}" {
					t.Errorf("the trust ledger changed: %q %v", b, err)
				}
			})
		}
	}
}
