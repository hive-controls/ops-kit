package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestDocsCLIScaffoldLintLLMsAndCatchup(t *testing.T) {
	repo := t.TempDir()

	// 1. scaffold
	var out, errBuf bytes.Buffer
	if code := run([]string{"docs", "scaffold", "--repo", repo}, &out, &errBuf); code != 0 {
		t.Fatalf("docs scaffold failed (%d): stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "created=4") {
		t.Fatalf("unexpected scaffold output:\n%s", out.String())
	}

	// 2. lint
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"docs", "lint", "--repo", repo, "--strict"}, &out, &errBuf); code != 0 {
		t.Fatalf("docs lint --strict failed (%d): stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "[PASS]") {
		t.Fatalf("expected [PASS], got:\n%s", out.String())
	}

	// 3. llms --check exits 1 before generation, 0 after generation
	out.Reset()
	if code := run([]string{"docs", "llms", "--repo", repo, "--check"}, &out, &errBuf); code != 1 {
		t.Fatalf("expected llms --check exit 1 when missing, got %d (%s)", code, out.String())
	}
	out.Reset()
	if code := run([]string{"docs", "llms", "--repo", repo}, &out, &errBuf); code != 0 {
		t.Fatalf("docs llms failed (%d): %s %s", code, out.String(), errBuf.String())
	}
	out.Reset()
	if code := run([]string{"docs", "llms", "--repo", repo, "--check"}, &out, &errBuf); code != 0 {
		t.Fatalf("expected llms --check exit 0 when fresh, got %d (%s)", code, out.String())
	}

	// 4. catchup --audit
	out.Reset()
	if code := run([]string{"docs", "catchup", "--repo", repo, "--audit"}, &out, &errBuf); code != 0 {
		t.Fatalf("docs catchup --audit failed (%d): %s %s", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "llms.txt=current") {
		t.Fatalf("unexpected catchup output:\n%s", out.String())
	}
}
