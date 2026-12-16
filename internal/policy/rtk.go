package policy

import (
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

var rtkAllowCommands = map[string]bool{
	"git status":   true,
	"git diff":     true,
	"git log":      true,
	"git show":     true,
	"git branch":   true,
	"ls":           true,
	"find":         true,
	"grep":         true,
	"rg":           true,
	"go test":      true,
	"pytest":       true,
	"cargo test":   true,
	"npm test":     true,
	"pnpm test":    true,
	"docker ps":    true,
	"docker logs":  true,
	"kubectl get":  true,
	"kubectl logs": true,
}

// RewriteForRTK compacts pure, single-statement read/test inspection commands via rtk
// strictly AFTER policy approval. Returns false if rtk is missing on PATH,
// the command already uses rtk, or the snippet uses compound operators/redirections.
func RewriteForRTK(command string, lookPath func(string) (string, error)) (string, bool) {
	trimmed := strings.TrimSpace(command)
	if trimmed == "" || lookPath == nil {
		return "", false
	}
	if _, err := lookPath("rtk"); err != nil {
		return "", false
	}

	parser := syntax.NewParser(syntax.Variant(syntax.LangBash))
	prog, err := parser.Parse(strings.NewReader(trimmed), "")
	if err != nil || len(prog.Stmts) != 1 {
		return "", false
	}
	stmt := prog.Stmts[0]
	if stmt.Background || stmt.Negated || len(stmt.Redirs) > 0 {
		return "", false
	}
	call, ok := stmt.Cmd.(*syntax.CallExpr)
	if !ok || len(call.Assigns) > 0 || len(call.Args) == 0 {
		return "", false
	}

	env := map[string]string{}
	first, ok1 := resolveWord(call.Args[0], env)
	if !ok1 {
		return "", false
	}
	normFirst := normalizeCommandName(first)
	if normFirst == "rtk" {
		return "", false
	}

	key := normFirst
	if len(call.Args) >= 2 {
		if second, ok2 := resolveWord(call.Args[1], env); ok2 && !strings.HasPrefix(second, "-") {
			two := normFirst + " " + strings.ToLower(second)
			if rtkAllowCommands[two] {
				key = two
			}
		}
	}
	if !rtkAllowCommands[key] {
		return "", false
	}
	return "rtk " + trimmed, true
}
