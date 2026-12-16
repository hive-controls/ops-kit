package doctor_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/doclint"
	"github.com/hive-controls/ops-kit/internal/doctor"
)

func TestDocsLintDoctorCheck(t *testing.T) {
	ctx := context.Background()

	// 1. Repository without .opskit.yaml or docs block returns pass [absent].
	plainRepo := t.TempDir()
	resAbsent := doctor.NewDocsLintCheck(plainRepo, true).Run(ctx)
	if resAbsent.Status != doctor.StatusPass || resAbsent.Mechanism != doctor.MechAbsent {
		t.Fatalf("expected pass [absent] when not opted in, got %+v", resAbsent)
	}
	if err := os.WriteFile(filepath.Join(plainRepo, ".opskit.yaml"), []byte("version: 1\nprofile: standard\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	resNoDocs := doctor.NewDocsLintCheck(plainRepo, true).Run(ctx)
	if resNoDocs.Status != doctor.StatusPass || resNoDocs.Mechanism != doctor.MechAbsent {
		t.Fatalf("expected pass [absent] without docs block, got %+v", resNoDocs)
	}

	// 2. Opted-in repo with scaffold + llms.txt returns pass [live].
	optRepo := t.TempDir()
	if err := os.WriteFile(filepath.Join(optRepo, ".opskit.yaml"), []byte("version: 1\nprofile: standard\ndocs:\n  layout: standard\n  wiki_lint: true\n  llms_txt: true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := doclint.Scaffold(optRepo, doclint.ScaffoldOptions{Layout: "standard"}); err != nil {
		t.Fatal(err)
	}

	// Missing llms.txt triggers warn.
	resWarn := doctor.NewDocsLintCheck(optRepo, true).Run(ctx)
	if resWarn.Status != doctor.StatusWarn || !strings.Contains(resWarn.Message, "llms.txt") {
		t.Fatalf("expected warn for missing llms.txt, got %+v", resWarn)
	}

	if _, err := doclint.GenerateLLMsTxt(optRepo, doclint.LLMsOptions{}); err != nil {
		t.Fatal(err)
	}
	resPass := doctor.NewDocsLintCheck(optRepo, true).Run(ctx)
	if resPass.Status != doctor.StatusPass || resPass.Mechanism != doctor.MechLive {
		t.Fatalf("expected pass [live] when docs and llms.txt current, got %+v", resPass)
	}

	// 3. Introducing a dead wikilink causes fail.
	if err := os.WriteFile(filepath.Join(optRepo, "docs", "broken.md"), []byte("---\nname: broken\ntitle: Broken\npurpose: Test\n---\nSee [[does-not-exist]].\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	resFail := doctor.NewDocsLintCheck(optRepo, true).Run(ctx)
	if resFail.Status != doctor.StatusFail {
		t.Fatalf("expected fail on dead wikilink, got %+v", resFail)
	}
}
