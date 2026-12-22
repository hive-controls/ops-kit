package webauthn

import (
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// nonStandardImports lists the imports of the Go files that are not the standard library's: an import path whose
// first element has a dot (a module host) or that names this module, and cgo's "C", which brings C code in.
func nonStandardImports(fset *token.FileSet, name string, src any) ([]string, error) {
	f, err := parser.ParseFile(fset, name, src, parser.ImportsOnly)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, im := range f.Imports {
		p, err := strconv.Unquote(im.Path.Value)
		if err != nil {
			return nil, err
		}
		first, _, _ := strings.Cut(p, "/")
		if p == "C" || strings.Contains(first, ".") || strings.Contains(p, "ops-kit") {
			out = append(out, p)
		}
	}
	return out, nil
}

// The package imports the standard library only, so a server can depend on it without the kit's internals. The
// check refuses a file that imports anything else (the negative control below).
func TestStandardLibraryOnly(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	read := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		bad, err := nonStandardImports(fset, f, nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(bad) > 0 {
			t.Errorf("%s imports %v", f, bad)
		}
		read++
	}
	if read < 4 {
		t.Fatalf("read %d files of the package", read)
	}
	for _, src := range []string{
		"package webauthn\nimport \"github.com/hive-controls/ops-kit/cockpitapi\"\n",
		"package webauthn\nimport x \"github.com/hive-controls/ops-kit/internal/approvals\"\n",
		"package webauthn\nimport \"golang.org/x/crypto/cryptobyte\"\n",
		"package webauthn\n// #include <stdlib.h>\nimport \"C\"\n",
	} {
		if bad, err := nonStandardImports(fset, "control.go", src); err != nil || len(bad) != 1 {
			t.Errorf("the check let through %q: %v %v", src, bad, err)
		}
	}
}
