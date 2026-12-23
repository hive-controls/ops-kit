package policy

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/paths"
)

// toolPaths checks the file paths of a (non-shell) tool call and records every finding.
func (s *scan) toolPaths(toolName string, ps []string, baseDir string) {
	pos := toolPosition(toolName)
	for _, p := range ps {
		if strings.TrimSpace(p) == "" {
			continue
		}
		found := func(what string) {
			s.add(&ruleFinding{
				RuleID:    ruleOverrideTamper,
				Reason:    fmt.Sprintf("direct tool access to %s %q is prohibited", what, p),
				ActionKey: "override-tamper:" + filepath.ToSlash(p),
				Guidance:  guardGuidance,
			})
		}
		if what, ok := s.guardFile(baseDir, p, pos); ok {
			found(what)
		} else {
			s.laterGuardFile(baseDir, p, pos, found)
		}
		if isSecretTargetMemo(s.lookups(), baseDir, p, s.pol.ExtraSecretPaths, s.timeout) {
			guidance := "reference secrets via equip.yaml secret refs instead of reading credential files directly"
			if isSettingsLocalPath(p) {
				guidance = "use 'opskit adopt --dry-run' or inspect settings.local.json directly as a human; direct agent reads are blocked because local settings may hold tokens"
			}
			s.add(&ruleFinding{
				RuleID:    ruleSecretFileAccess,
				Reason:    fmt.Sprintf("access to secret-bearing path %q is blocked by policy", p),
				ActionKey: "secret:" + filepath.ToSlash(p),
				Guidance:  guidance,
			})
		}
	}
}

func isSettingsLocalPath(p string) bool {
	base := strings.ToLower(path.Base(strings.ReplaceAll(strings.TrimSpace(p), `\`, `/`)))
	return base == "settings.local.json"
}

func isSecretTarget(baseDir, candidate string, extraSecrets []string) bool {
	return isSecretTargetMemo(nil, baseDir, candidate, extraSecrets, paths.DefaultTimeout)
}

// isSecretTargetMemo is whether candidate is a secret file, its lookups kept in m and bounded by timeout from now (the
// decision's own time limit, scan.timeout).
func isSecretTargetMemo(m *paths.Memo, baseDir, candidate string, extraSecrets []string, timeout time.Duration) bool {
	if paths.IsSecretPathResolvedWithin(m, baseDir, candidate, timeout) {
		return true
	}
	return matchesExtraSecret(candidate, extraSecrets)
}

// lookups is the decision's memo of file-system answers, made on first use.
func (s *scan) lookups() *paths.Memo {
	if s.extra {
		return s.x.memo // the added phase's own (added.go)
	}
	if s.memo == nil {
		s.memo = paths.NewMemo()
	}
	return s.memo
}

func matchesExtraSecret(candidate string, extraSecrets []string) bool {
	if len(extraSecrets) == 0 {
		return false
	}
	norm := strings.ToLower(path.Clean(strings.ReplaceAll(strings.TrimSpace(candidate), `\`, `/`)))
	if norm == "" || norm == "." {
		return false
	}
	for _, pat := range extraSecrets {
		pNorm := strings.ToLower(path.Clean(strings.ReplaceAll(strings.TrimSpace(pat), `\`, `/`)))
		if pNorm == "" {
			continue
		}
		if norm == pNorm || strings.HasSuffix(norm, "/"+pNorm) {
			return true
		}
		if matched, _ := path.Match(pNorm, path.Base(norm)); matched {
			return true
		}
	}
	return false
}

// commandRules runs every rule on one simple command and records all its findings.
func (s *scan) commandRules(cmd string, args []string, argOK []bool, assigns map[string]string, baseDir string) {
	norm := normalizeCommandName(cmd)

	// The guard's own files, judged by the names the command writes and where (guardfiles.go).
	if cwdCommands[norm] {
		s.noteCd(args, baseDir)
		s.cwdMoved = true
	}
	// override-tamper and secret-file-access are the permanent floor (see registry.go): never gated by `disabled`.
	s.guardArgs(norm, args, baseDir)

	// The commands that grant what the floor withholds are for a person at their own terminal, never for an
	// agent tool call (permanent, like the tokens they write).
	if name, ok := humanOnlySubcommand(cmd, args); ok {
		s.add(humanOnlyFinding(name))
	}

	// Secret-file exfiltration/modification across file readers, fetchers, interpreters, and encoders.
secretLoop:
	for _, arg := range args {
		if looksLikeFlagOnly(arg) {
			continue
		}
		for _, candidate := range extractPathCandidates(arg) {
			if isSecretTargetMemo(s.lookups(), baseDir, candidate, s.pol.ExtraSecretPaths, s.timeout) && (isSecretAccessCommand(norm, arg) || s.psNames && psSecretReaders[norm]) {
				guidance := "use 'opskit exec-env' or safe template files (.env.example) instead of reading plaintext secrets"
				if isSettingsLocalPath(candidate) {
					guidance = "use 'opskit adopt --dry-run' or inspect settings.local.json directly as a human; direct agent reads are blocked because local settings may hold tokens"
				}
				s.add(&ruleFinding{
					RuleID:    ruleSecretFileAccess,
					Reason:    fmt.Sprintf("command %q references protected secret path %q", norm, candidate),
					ActionKey: "secret:" + norm + ":" + candidate,
					Guidance:  guidance,
				})
				break secretLoop
			}
		}
	}

	// Check inline interpreter scripts (python -c, node -e, ruby -e, perl -e, php -r).
	if isScriptInterpreter(norm) {
		for _, snippet := range extractInterpreterSnippets(norm, args) {
			s.interpreterSnippet(norm, snippet, baseDir)
		}
	}

	// Check destructive filesystem removal or formatting.
	if !s.disabled["destructive-fs"] {
		s.addAll(evaluateDestructiveFS(norm, args, baseDir, s.scopeRoot, func(t string) bool { return s.protectedDelete(baseDir, t) }))
		// The second reading of a PowerShell "\" path (pathReadings) is an added judgement: after main's reading.
		if !s.extra && s.psSpell && runtime.GOOS != "windows" && slices.ContainsFunc(args, func(a string) bool { return strings.Contains(a, `\`) }) {
			args := slices.Clone(args)
			s.later(func() {
				if s.chargeReadings(args) {
					s.addAll(evaluateDestructiveFS(norm, args, baseDir, s.scopeRoot, func(t string) bool { return s.protectedDelete(baseDir, t) }))
				}
			})
		}
		if s.psNames && psFormatCommands[norm] {
			s.add(formattingFinding(norm))
		}
	}

	// Check git bypass / destructive push operations.
	if norm == "git" {
		s.addAll(evaluateGitCommand(args, assigns, s.pol, s.disabled))
		// A program git runs is judged as shell text; one main did not judge (an ext:: program, a setting after the
		// word main stopped at) is an added judgement, so it runs after main's reading (added.go).
		addedProgram := func(name, v string, known bool) {
			s.later(func() { s.runsProgram(name, v, known, nil, 0, baseDir) })
		}
		for _, g := range gitSettings(args) {
			known := g.at >= len(argOK) || argOK[g.at]
			// url.<base>.insteadOf and pushInsteadOf rewrite a remote's URL to <base>: an ext:: base runs its program.
			if base, ok := gitInsteadOfExt(g.name); ok {
				addedProgram("ext::", extCommand(base), known)
			}
			// The name is enough, also with --config-env: any value changes which hooks git runs.
			if strings.EqualFold(g.name, "core.hooksPath") && !s.disabled["git-no-verify"] {
				s.add(&ruleFinding{
					RuleID: "git-no-verify",
					Reason: "setting git core.hooksPath changes which hooks git runs; to use a repository's own hooks folder, " +
						"run this command yourself, or run `opskit git-gate install`",
					ActionKey: "git:hooksPath",
				})
				continue
			}
			if g.fromEnv {
				continue // --config-env: the value is an environment variable's, not in the text
			}
			if reason, forced := forcedPushSetting(g.name, g.value); forced && !s.disabled["git-force-push"] {
				s.add(&ruleFinding{RuleID: "git-force-push", Reason: reason, ActionKey: "git:push:force"})
			}
			switch {
			case gitShellKey(g.name, g.value) && !g.beyond: // git runs the value as a command line
				s.runsProgram(g.name, strings.TrimPrefix(g.value, "!"), known, nil, 0, baseDir)
			case gitShellKey(g.name, g.value):
				addedProgram(g.name, strings.TrimPrefix(g.value, "!"), known)
			case strings.HasPrefix(g.value, "ext::"):
				addedProgram("ext::", extCommand(g.value), known)
			}
		}
		// An ext:: URL (a remote, a clone source, or an option's value: --remote=, --repo=) runs the program it names.
		for i, a := range args {
			if _, v, ok := strings.Cut(a, "="); ok && strings.HasPrefix(a, "--") && strings.HasPrefix(v, "ext::") {
				a = v
			}
			if strings.HasPrefix(a, "ext::") {
				addedProgram("ext::", extCommand(a), i >= len(argOK) || argOK[i])
			}
		}
	}
}

// runsProgram judges a value a program hands to a shell (sh -c) as that shell text. A value that cannot be read in
// advance is refused: any part of it can hold further commands.
func (s *scan) runsProgram(name, v string, known bool, env map[string]string, depth int, baseDir string) {
	if known {
		s.evalShell(strings.TrimLeft(v, "| "), copyEnv(env), depth+1, baseDir) // LESSOPEN may start with a pipe
	} else if !s.disabled["indirect-shell-exec"] {
		s.add(&ruleFinding{
			RuleID:    "indirect-shell-exec",
			Reason:    fmt.Sprintf("%s is set to a command that cannot be read in advance", name),
			ActionKey: "indirect-shell-exec:" + name,
		})
	}
}

// extCommand is the command an ext:: URL runs, as shell text of the same words: git splits the URL at unescaped
// spaces and runs the first word with the others as its arguments, with no shell; "% " is a space inside a word,
// "%%" a percent sign, "%s" and "%S" the service's name. A word that starts with "%G" or "%V" "will not be passed
// to <command>" (git-remote-ext), so it is dropped: the program judged is the one git runs.
func extCommand(url string) string {
	var words []string
	var w strings.Builder
	inWord, drop := false, false
	rest := strings.TrimPrefix(url, "ext::")
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		if !inWord && c != ' ' {
			inWord, drop = true, c == '%' && i+1 < len(rest) && (rest[i+1] == 'G' || rest[i+1] == 'V')
		}
		switch {
		case c == '%' && i+1 < len(rest):
			i++
			switch rest[i] {
			case 's':
				w.WriteString("receive-pack")
			case 'S':
				w.WriteString("git-receive-pack")
			default:
				w.WriteByte(rest[i])
			}
		case c == ' ':
			if w.Len() > 0 && !drop {
				words = append(words, w.String())
			}
			w.Reset()
			inWord = false
		default:
			w.WriteByte(c)
		}
	}
	if w.Len() > 0 && !drop {
		words = append(words, w.String())
	}
	for i, word := range words {
		words[i] = "'" + strings.ReplaceAll(word, "'", `'\''`) + "'"
	}
	return strings.Join(words, " ")
}

// gitSetting is one setting a git command line sets; at is the index of the argument that holds its value. fromEnv:
// set with --config-env, from an environment variable whose value the text does not hold. beyond: after the word
// main's reading stopped at, so main never read it.
type gitSetting struct {
	name, value string
	at          int
	fromEnv     bool
	beyond      bool
}

// gitInsteadOfExt is the URL base of a url.<base>.insteadOf or url.<base>.pushInsteadOf setting when it is an
// ext:: URL.
func gitInsteadOfExt(key string) (string, bool) {
	l := strings.ToLower(key)
	if !strings.HasPrefix(l, "url.") {
		return "", false
	}
	for _, suf := range []string{".pushinsteadof", ".insteadof"} {
		if strings.HasSuffix(l, suf) {
			base := key[len("url.") : len(key)-len(suf)]
			return base, strings.HasPrefix(base, "ext::")
		}
	}
	return "", false
}

// gitShellKey reports a git setting whose value git runs as a command line; an alias or credential helper only
// when it starts with "!".
func gitShellKey(key, value string) bool {
	switch k := strings.ToLower(key); {
	case k == "core.pager", k == "core.sshcommand", k == "core.editor", k == "sequence.editor", k == "diff.external", strings.HasPrefix(k, "pager."):
		return true
	case strings.HasPrefix(k, "alias."), k == "credential.helper":
		return strings.HasPrefix(value, "!")
	}
	return false
}

// gitSettings are the settings a git command line sets: -c key=value before the subcommand, and git config [set]
// key value. A config command that reads, lists or removes sets nothing.
func gitSettings(args []string) []gitSetting {
	var out []gitSetting
	beyond := false
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case strings.HasPrefix(a, "-c") && strings.ContainsAny(a, " \t"):
			// An unquoted variable holding several options: bash splits it into words.
			f := strings.Fields(a)
			for j := 0; j < len(f); j++ {
				kv := ""
				if f[j] == "-c" && j+1 < len(f) {
					j++
					kv = f[j]
				} else if strings.HasPrefix(f[j], "-c") {
					kv = f[j][2:]
				}
				if k, v, ok := strings.Cut(kv, "="); ok {
					out = append(out, gitSetting{name: k, value: v, at: i, beyond: beyond})
				}
			}
		case a == "-c" && i+1 < len(args), strings.HasPrefix(a, "-c") && len(a) > 2:
			kv := strings.TrimPrefix(a, "-c")
			if kv == "" {
				i++
				kv = args[i]
			}
			if k, v, ok := strings.Cut(kv, "="); ok {
				out = append(out, gitSetting{name: k, value: v, at: i, beyond: beyond})
			}
		case a == "--config-env" && i+1 < len(args), strings.HasPrefix(a, "--config-env="):
			// --config-env=<name>=<envvar>: git splits at the last "=", an environment variable's name has none.
			kv, ok := strings.CutPrefix(a, "--config-env=")
			if !ok {
				// The next word is taken only when it can be one: not an option, and holding a "=". main stopped
				// reading at such a word (a subcommand to it), so taking it can only add findings; any other word is
				// left to main's reading.
				kv = args[i+1]
				if strings.HasPrefix(kv, "-") || !strings.Contains(kv, "=") {
					continue
				}
				i++
				beyond = true // main stopped at this word: what follows is the added reading's only
			}
			if j := strings.LastIndexByte(kv, '='); j > 0 {
				out = append(out, gitSetting{name: kv[:j], at: i, fromEnv: true, beyond: beyond})
			}
		case a == "-C" || a == "--git-dir" || a == "--work-tree" || a == "--namespace":
			i++
		case strings.HasPrefix(a, "-"):
		case strings.EqualFold(a, "config"):
			var pos []int
			for j := i + 1; j < len(args); j++ {
				switch b := strings.ToLower(args[j]); {
				case b == "--get" || b == "--get-all" || b == "--get-regexp" || b == "--unset" || b == "--unset-all" ||
					b == "-l" || b == "--list" || b == "--remove-section" || b == "--rename-section" ||
					len(pos) == 0 && (b == "get" || b == "unset" || b == "list"):
					return out
				case b == "-f" || b == "--file" || b == "--blob" || b == "--type" || b == "--default" || b == "--comment":
					j++
				case strings.HasPrefix(b, "-"), b == "set" && len(pos) == 0:
				default:
					pos = append(pos, j)
				}
			}
			if len(pos) >= 2 {
				out = append(out, gitSetting{name: args[pos[0]], value: args[pos[1]], at: pos[1], beyond: beyond})
			}
			return out
		default:
			return out
		}
	}
	return out
}

func isSecretAccessCommand(normCmd, rawArg string) bool {
	if strings.HasPrefix(rawArg, "@") || strings.Contains(strings.ToLower(rawArg), "file://") {
		return true
	}
	if _, val, ok := strings.Cut(rawArg, "="); ok && strings.HasPrefix(val, "@") {
		return true
	}
	switch normCmd {
	case "cat", "head", "tail", "less", "more", "bat", "sed", "awk", "grep", "rg", "jq", "yq",
		"base64", "xxd", "od", "hexdump", "strings", "tee", "cp", "mv", "rm", "del", "touch",
		"truncate", "chmod", "chown", "ln", "curl", "wget", "http", "xh", "scp", "rsync", "sftp",
		"tar", "zip", "unzip", "gzip", "python", "python3", "node", "ruby", "perl", "php",
		"psql", "sqlite3", "source", ".", "type", "gc", "get-content":
		return true
	}
	return false
}

func looksLikeFlagOnly(arg string) bool {
	return strings.HasPrefix(arg, "-") && !strings.ContainsAny(arg, "@/=:\\")
}

func extractPathCandidates(arg string) []string {
	out := []string{arg}
	if strings.HasPrefix(arg, "-") {
		if _, after, ok := strings.Cut(arg, "="); ok && after != "" {
			out = append(out, after)
		}
		if idx := strings.IndexByte(arg, '@'); idx >= 0 && idx+1 < len(arg) {
			out = append(out, arg[idx+1:])
		}
	}
	return out
}

func isScriptInterpreter(norm string) bool {
	switch norm {
	case "python", "python3", "node", "ruby", "perl", "php":
		return true
	}
	return false
}

func extractInterpreterSnippets(norm string, args []string) []string {
	var shortFlags string
	var shortValFlags string
	var shortOptValFlags string
	var longFlags []string
	switch norm {
	case "python", "python3":
		shortFlags = "c"
		shortValFlags = "WXmQ"
	case "node":
		shortFlags = "ep"
		shortValFlags = "rC"
		longFlags = []string{"--eval", "--print"}
	case "ruby":
		shortFlags = "e"
		shortValFlags = "CEFIKr"
		shortOptValFlags = "iTWx"
	case "perl":
		shortFlags = "eE"
		shortValFlags = "IF"
		shortOptValFlags = "iMmCdDx"
	case "php":
		shortFlags = "rRBE"
		shortValFlags = "cdfFzStT"
	default:
		return nil
	}

	var snippets []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		matchedLong := false
		for _, lf := range longFlags {
			if a == lf {
				if lf == "--print" && i+1 < len(args) && isNodeEvalArg(args[i+1]) {
					matchedLong = true
					break
				}
				if i+1 < len(args) {
					snippets = append(snippets, args[i+1])
					i++
				}
				matchedLong = true
				break
			}
			if strings.HasPrefix(a, lf+"=") {
				snippets = append(snippets, a[len(lf)+1:])
				matchedLong = true
				break
			}
		}
		if matchedLong {
			continue
		}
		if len(a) >= 2 && a[0] == '-' && a[1] != '-' {
			for k := 1; k < len(a); k++ {
				ch := a[k]
				if strings.IndexByte(shortValFlags, ch) >= 0 {
					if k+1 == len(a) && i+1 < len(args) {
						i++
					}
					break
				}
				if strings.IndexByte(shortOptValFlags, ch) >= 0 {
					break
				}
				if strings.IndexByte(shortFlags, ch) >= 0 {
					if norm == "node" && k+1 < len(a) && ((ch == 'p' && a[k+1] == 'e') || (ch == 'e' && a[k+1] == 'p')) {
						if k+2 < len(a) {
							snippets = append(snippets, a[k+1:], a[k+2:])
						} else if i+1 < len(args) {
							snippets = append(snippets, args[i+1])
							i++
						}
						break
					}
					if k+1 < len(a) {
						snippets = append(snippets, a[k+1:])
					} else if norm == "node" && ch == 'p' && i+1 < len(args) && isNodeEvalArg(args[i+1]) {
						// `-p -e <code>` uses -p as a print modifier for -e; let next arg extract <code>.
					} else if i+1 < len(args) {
						snippets = append(snippets, args[i+1])
						i++
					}
					break
				}
			}
		}
	}
	return snippets
}

func isNodeEvalArg(arg string) bool {
	return arg == "-e" || arg == "--eval" || strings.HasPrefix(arg, "--eval=") || (len(arg) > 2 && strings.HasPrefix(arg, "-e"))
}

// interpreterSnippet checks an inline interpreter script: recursive root/home deletion and secret references.
func (s *scan) interpreterSnippet(norm, snippet, baseDir string) {
	lower := strings.ToLower(snippet)
	if !s.disabled["destructive-fs"] && (strings.Contains(lower, "shutil.rmtree") || strings.Contains(lower, "rmsync")) &&
		(strings.Contains(lower, `"/"`) || strings.Contains(lower, `'/'`) || strings.Contains(lower, "~")) {
		s.add(&ruleFinding{
			RuleID:    "destructive-fs",
			Reason:    fmt.Sprintf("%s inline script attempts recursive root/home deletion", norm),
			ActionKey: norm + ":rmtree",
		})
	}
	if hit, ok := findInlineSecretReference(s.lookups(), norm, snippet, baseDir, s.pol.ExtraSecretPaths, s.timeout); ok {
		s.add(&ruleFinding{
			RuleID:    ruleSecretFileAccess,
			Reason:    fmt.Sprintf("%s inline script references secret material (%s)", norm, hit),
			ActionKey: "secret:" + norm + ":" + hit,
			Guidance:  "use 'opskit exec-env' or safe template files (.env.example) instead of reading plaintext secrets",
		})
	}
}

type inlineToken struct {
	text           string
	quoted         bool
	precededByExpr bool
}

func findInlineSecretReference(m *paths.Memo, norm, snippet, baseDir string, extraSecrets []string, timeout time.Duration) (string, bool) {
	isSecret := func(c string) bool { return isInlineSecretTarget(m, baseDir, c, extraSecrets, timeout) }
	for _, tok := range scanInlineSnippetTokens(norm, snippet) {
		if hit, ok := inlineSecretToken(tok, isSecret, extraSecrets); ok {
			return hit, true
		}
	}
	return "", false
}

// inlineSecretToken reports the secret file one token of inline code names, if any, by isSecret.
func inlineSecretToken(tok inlineToken, isSecret func(string) bool, extraSecrets []string) (string, bool) {
	if tok.quoted {
		trimmed := strings.TrimSpace(tok.text)
		if trimmed == "" {
			return "", false
		}
		if isSecret(trimmed) {
			return trimmed, true
		}
		if stripped := strings.TrimLeft(trimmed, "<>+|"); stripped != trimmed && stripped != "" {
			if isSecret(stripped) {
				return stripped, true
			}
		}
		for _, sub := range splitInlineSubTokens(trimmed) {
			if isSecret(sub) {
				return sub, true
			}
		}
		return "", false
	}
	t := strings.TrimSpace(tok.text)
	if t == "" {
		return "", false
	}
	if matchesExtraSecret(t, extraSecrets) {
		return t, true
	}
	if tok.precededByExpr && strings.HasPrefix(t, ".") {
		return "", false
	}
	if looksLikeUnquotedPath(t) && isSecret(t) {
		return t, true
	}
	return "", false
}

func isInlineSecretTarget(m *paths.Memo, baseDir, candidate string, extraSecrets []string, timeout time.Duration) bool {
	if matchesExtraSecret(candidate, extraSecrets) {
		return true
	}
	if isExemptEnvTemplate(baseDir, candidate, timeout) {
		return false
	}
	return paths.IsSecretPathResolvedWithin(m, baseDir, candidate, timeout)
}

// isNamedSecret is isInlineSecretTarget by the name alone, with no file-system lookup: the literal-name scan
// judges names, not where links lead.
func isNamedSecret(baseDir, candidate string, extraSecrets []string, timeout time.Duration) bool {
	if matchesExtraSecret(candidate, extraSecrets) {
		return true
	}
	return !isExemptEnvTemplate(baseDir, candidate, timeout) && paths.IsSecretPath(candidate)
}

// isExemptEnvTemplate is whether candidate is a dot-env template, and resolves there; its lookups are bounded by
// timeout from now (the decision's own time limit, scan.timeout).
func isExemptEnvTemplate(baseDir, candidate string, timeout time.Duration) bool {
	s := strings.TrimSpace(candidate)
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	s = strings.TrimLeft(s, "<>+|@")
	s = strings.ReplaceAll(s, `\`, `/`)
	cleaned := path.Clean(s)
	if cleaned == "" || cleaned == "." {
		return false
	}
	base := strings.ToLower(path.Base(cleaned))
	if !paths.IsEnvTemplate(base) {
		return false
	}
	if dir := path.Dir(cleaned); dir != "." && dir != "/" && paths.IsSecretPath(dir+"/safe.txt") {
		return false
	}
	if strings.TrimSpace(baseDir) != "" {
		cand := s
		if !filepath.IsAbs(cand) {
			cand = filepath.Join(baseDir, filepath.FromSlash(cand))
		}
		res := paths.NewDefaultCanonicalizerWithin(baseDir, timeout).Canonicalize(cand)
		if !res.Understood() {
			// A path the resolver does not understand (a network location, a name rule, the lookup cap or the
			// deadline) is not shown to be the template it is spelled as: not exempt, as for a link to a secret file.
			return false
		}
		resBase := path.Base(res.Path)
		if !paths.IsEnvTemplate(resBase) && paths.IsSecretPath(res.Path) {
			return false
		}
	}
	return true
}

func looksLikeUnquotedPath(tok string) bool {
	return strings.HasPrefix(tok, ".") || strings.HasPrefix(tok, "/") || strings.HasPrefix(tok, "~") || strings.ContainsAny(tok, `/\`)
}

func interpreterCommentSyntax(norm string) (hashComments, slashComments bool) {
	switch norm {
	case "python", "python3", "ruby", "perl":
		return true, false
	case "node":
		return false, true
	case "php":
		return true, true
	case "powershell":
		return false, false
	default:
		return true, true
	}
}

func skipInlineLineComment(snippet string, i int) int {
	n := len(snippet)
	for i < n && snippet[i] != '\n' && snippet[i] != '\r' {
		if snippet[i] == '\\' && i+1 < n && (snippet[i+1] == 'n' || snippet[i+1] == 'r') {
			return i + 1
		}
		i++
	}
	return i
}

func scanInlineSnippetTokens(norm, snippet string) []inlineToken {
	var out []inlineToken
	hashComments, slashComments := interpreterCommentSyntax(norm)
	n := len(snippet)
	unquotedStart := -1
	flushUnquoted := func(end int) {
		if unquotedStart >= 0 && end > unquotedStart {
			preceded := unquotedStart > 0 && (snippet[unquotedStart-1] == ')' || snippet[unquotedStart-1] == ']')
			out = append(out, inlineToken{
				text:           snippet[unquotedStart:end],
				quoted:         false,
				precededByExpr: preceded,
			})
		}
		unquotedStart = -1
	}

	for i := 0; i < n; i++ {
		c := snippet[i]
		if c == '\'' || c == '"' || c == '`' {
			flushUnquoted(i)
			q := c
			if q != '`' && i+2 < n && snippet[i+1] == q && snippet[i+2] == q {
				start := i + 3
				j := start
				for j < n {
					if snippet[j] == '\\' && j+1 < n {
						j += 2
						continue
					}
					if j+2 < n && snippet[j] == q && snippet[j+1] == q && snippet[j+2] == q {
						break
					}
					j++
				}
				out = append(out, inlineToken{text: snippet[start:j], quoted: true})
				if j+2 < n {
					i = j + 2
				} else {
					i = n
				}
				continue
			}
			start := i + 1
			j := start
			for j < n {
				if snippet[j] == '\\' && j+1 < n {
					j += 2
					continue
				}
				if snippet[j] == q {
					break
				}
				j++
			}
			out = append(out, inlineToken{text: snippet[start:j], quoted: true})
			i = j
			continue
		}
		if hashComments && c == '#' && !(i > 0 && snippet[i-1] == '$') && !(norm == "php" && i+1 < n && snippet[i+1] == '[') {
			flushUnquoted(i)
			i = skipInlineLineComment(snippet, i+1)
			continue
		}
		if slashComments && c == '/' && i+1 < n {
			if snippet[i+1] == '/' {
				flushUnquoted(i)
				i = skipInlineLineComment(snippet, i+2)
				continue
			}
			if snippet[i+1] == '*' {
				flushUnquoted(i)
				i += 2
				for i+1 < n && !(snippet[i] == '*' && snippet[i+1] == '/') {
					i++
				}
				if i+1 < n {
					i++
				} else {
					i = n
				}
				continue
			}
		}
		if isInlineDelimiter(c) {
			flushUnquoted(i)
			continue
		}
		if unquotedStart < 0 {
			unquotedStart = i
		}
	}
	flushUnquoted(n)
	return out
}

func isInlineDelimiter(c byte) bool {
	switch c {
	case ' ', '\t', '\r', '\n', ';', '|', '&', '<', '>', '(', ')', '[', ']', '{', '}', ',', '=', '+', '*', '?', '!', '#':
		return true
	}
	return false
}

func splitInlineSubTokens(s string) []string {
	var out []string
	start := -1
	for i := 0; i < len(s); i++ {
		c := s[i]
		sep := false
		switch c {
		case ' ', '\t', '\r', '\n', ';', '|', '&', '<', '>', '(', ')', '[', ']', '{', '}', ',', '\'', '"', '`':
			sep = true
		}
		if sep {
			if start >= 0 && i > start {
				out = append(out, s[start:i])
			}
			start = -1
		} else if start < 0 {
			start = i
		}
	}
	if start >= 0 && len(s) > start {
		out = append(out, s[start:])
	}
	return out
}

func formattingFinding(norm string) *ruleFinding {
	return &ruleFinding{
		RuleID:    "destructive-fs",
		Reason:    fmt.Sprintf("filesystem formatting command %q is blocked", norm),
		ActionKey: norm,
	}
}

// evaluateDestructiveFS judges formatting, raw device writes, recursive chmod/chown against a root, and deletes:
// a recursive delete or find -delete must not reach a target protectedDelete reports.
func evaluateDestructiveFS(norm string, args []string, baseDir, scopeRoot string, protectedDelete func(string) bool) []*ruleFinding {
	var out []*ruleFinding
	switch norm {
	case "mkfs", "mkfs.ext4", "mkfs.xfs", "mkfs.vfat", "format":
		out = append(out, formattingFinding(norm))
	case "dd":
		for _, a := range args {
			if strings.HasPrefix(strings.ToLower(a), "of=/dev/") {
				out = append(out, &ruleFinding{
					RuleID:    "destructive-fs",
					Reason:    fmt.Sprintf("raw block-device write %q is blocked", a),
					ActionKey: "dd:" + a,
				})
			}
		}
	case "find":
		hasDelete := false
		var targets []string
		for _, a := range args {
			if a == "-delete" {
				hasDelete = true
			} else if !strings.HasPrefix(a, "-") && len(targets) == 0 {
				targets = append(targets, a)
			}
		}
		if hasDelete {
			for _, t := range targets {
				if protectedDelete(t) {
					out = append(out, &ruleFinding{
						RuleID:    "destructive-fs",
						Reason:    fmt.Sprintf("find -delete against sensitive root %q is blocked", t),
						ActionKey: "find-delete:" + t,
					})
				}
			}
		}
	case "chmod", "chown":
		hasRec := false
		for _, a := range args {
			if a == "-R" || a == "--recursive" {
				hasRec = true
			}
		}
		if hasRec {
			for _, a := range args {
				if !strings.HasPrefix(a, "-") && isCatastrophicTarget(a, baseDir, scopeRoot) {
					out = append(out, &ruleFinding{
						RuleID:    "destructive-fs",
						Reason:    fmt.Sprintf("recursive %s against %q is blocked", norm, a),
						ActionKey: norm + ":" + a,
					})
				}
			}
		}
	case "rm", "del", "rmdir", "rd", "remove-item", "ri":
		recursive := norm == "rmdir" || norm == "rd"
		var targets []string
		endOfFlags := false
		for _, a := range args {
			if a == "--" {
				endOfFlags = true
				continue
			}
			if !endOfFlags && strings.HasPrefix(a, "-") {
				lower := strings.ToLower(a)
				if lower == "--recursive" || lower == "-recurse" || (!strings.HasPrefix(lower, "--") && strings.ContainsRune(lower[1:], 'r')) {
					recursive = true
				}
				continue
			}
			if !endOfFlags && (strings.EqualFold(a, "/s") || strings.EqualFold(a, "/q")) {
				if strings.EqualFold(a, "/s") {
					recursive = true
				}
				continue
			}
			targets = append(targets, a)
		}
		if !recursive {
			return out
		}
		for _, t := range targets {
			if protectedDelete(t) {
				out = append(out, &ruleFinding{
					RuleID:    "destructive-fs",
					Reason:    fmt.Sprintf("recursive delete targeting protected path %q is blocked", t),
					ActionKey: "rm-rf:" + t,
				})
			}
		}
	}
	return out
}

func isCatastrophicTarget(target, baseDir, scopeRoot string) bool {
	t := strings.TrimSpace(strings.ReplaceAll(target, `\`, `/`))
	if t == "" {
		return false
	}
	cleaned := path.Clean(t)
	if isDriveRoot(cleaned) && !strings.HasPrefix(t, ".") {
		return true
	}
	if cleaned == "/" || cleaned == "/*" || cleaned == "*" || cleaned == "." || cleaned == ".." ||
		cleaned == "~" || strings.HasPrefix(cleaned, "~/") && path.Clean(cleaned) == "~" ||
		cleaned == "$HOME" || cleaned == "${HOME}" || strings.HasSuffix(strings.ToLower(cleaned), ":/") ||
		cleaned == "$USERPROFILE" || cleaned == "%USERPROFILE%" {
		return true
	}
	for _, home := range []string{"${HOME}", "$HOME", "${USERPROFILE}", "$USERPROFILE", "~"} {
		if rest, ok := strings.CutPrefix(t, home); ok {
			if rest = strings.TrimPrefix(rest, "/"); rest == "" || rest == "*" {
				return true
			}
			break
		}
	}
	sysRoots := map[string]bool{
		"/bin": true, "/boot": true, "/dev": true, "/etc": true, "/home": true,
		"/lib": true, "/lib64": true, "/opt": true, "/root": true, "/sbin": true,
		"/sys": true, "/tmp": true, "/usr": true, "/users": true, "/var": true,
		"/system": true, "/library": true, "/applications": true, "c:/windows": true, "c:/users": true,
	}
	if sysRoots[strings.ToLower(cleaned)] {
		return true
	}
	if scopeRoot != "" {
		absTarget := resolveAbsForCompare(baseDir, target)
		absScope := resolveAbsForCompare(scopeRoot, ".")
		if strings.EqualFold(filepath.Clean(absTarget), filepath.Clean(absScope)) {
			return true
		}
	}
	return false
}

// The protected delete targets (SECURITY.md lists them). A tree is protected with everything in it; the contents of
// an owned folder, a place under a tree that an ordinary user owns, are not (the folder itself is).
var (
	protectedTrees = []string{
		"/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/boot", "/dev", "/etc", "/proc", "/sys", "/var",
		"/system", "/private/etc", "/private/var", "c:/windows", "c:/program files", "c:/program files (x86)",
	}
	ownedFolders = []string{
		"/usr/local", "/var/tmp", "/var/folders", "/var/home", "/private/var/tmp", "/private/var/folders", "/private/var/home", "/dev/shm",
		"c:/windows/temp",
	}
	protectedHives = []string{"hklm:", "hkcr:", "registry::hkey_local_machine", "registry::hkey_classes_root"}
)

// protectedDelete reports a delete target that must not be removed with everything in it: isCatastrophicTarget's
// roots, the working directory however it is spelled ($PWD, $(pwd), %CD%), the repository's own .git folder or
// everything in it, a protected tree outside its owned folders, and a registry hive. The target is judged as
// spelled and as the resolver resolves it (links, short names, MSYS and WSL drive forms), in every reading of its
// path (pathReadings).
func (s *scan) protectedDelete(baseDir, target string) bool {
	for _, r := range s.pathReadings(target) {
		if s.protectedDeleteAs(baseDir, r) {
			return true
		}
	}
	return false
}

// protectedDeleteAs judges one reading of a delete target.
func (s *scan) protectedDeleteAs(baseDir, target string) bool {
	t := strings.TrimSpace(target)
	for _, wd := range []string{"$PWD", "${PWD}", "%CD%", "%cd%"} {
		if rest, ok := strings.CutPrefix(t, wd); ok && (rest == "" || rest[0] == '/' || rest[0] == '\\') {
			t = "." + rest
		}
	}
	if isCatastrophicTarget(t, baseDir, s.scopeRoot) {
		return true
	}
	hive := strings.TrimPrefix(strings.ToLower(t), `microsoft.powershell.core\`)
	for _, h := range protectedHives {
		if strings.HasPrefix(hive, h) {
			return true
		}
	}
	c := s.canon(baseDir)
	resolved := func(p string) string {
		r := c.Canonicalize(p)
		if !r.Understood() {
			return strings.ToLower(r.Lexical)
		}
		return strings.ToLower(r.Path)
	}
	got := resolved(t)
	if git := resolved(filepath.Join(s.scopeRoot, ".git")); got == git || path.Dir(got) == git && strings.ContainsAny(path.Base(got), "*?[") {
		return true
	}
	return inProtectedTree(strings.ToLower(path.Clean(strings.ReplaceAll(t, `\`, "/")))) || inProtectedTree(got)
}

// inProtectedTree reports a clean, lower-case, forward-slash path in a protected tree and not in an owned folder.
func inProtectedTree(p string) bool {
	trees, owned := protectedTrees, ownedFolders
	if runtime.GOOS == "windows" {
		for _, v := range []string{"SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"} {
			if d := strings.ToLower(path.Clean(filepath.ToSlash(os.Getenv(v)))); len(d) > 3 {
				trees = append(trees, d)
				if v == "SystemRoot" {
					owned = append(owned, d+"/temp")
				}
			}
		}
	}
	for _, o := range owned {
		if strings.HasPrefix(p, o+"/") {
			return false
		}
	}
	for _, t := range trees {
		if p == t || strings.HasPrefix(p, t+"/") {
			return true
		}
	}
	return false
}

// isDriveRoot reports a Windows drive root, or everything in it, as path.Clean leaves it ("C:", "C:/*").
func isDriveRoot(cleaned string) bool {
	l := strings.TrimSuffix(strings.ToLower(cleaned), "/*")
	return len(l) == 2 && l[1] == ':' && l[0] >= 'a' && l[0] <= 'z'
}

// gitRunsHooks are the git subcommands that run git-gate's hooks.
var gitRunsHooks = map[string]bool{"commit": true, "push": true, "merge": true, "am": true, "rebase": true, "cherry-pick": true, "revert": true}

func evaluateGitCommand(args []string, assigns map[string]string, pol formats.PolicyConfig, disabled map[string]bool) []*ruleFinding {
	var out []*ruleFinding
	// Parse global git flags (-C dir, -c k=v, --git-dir=..., --work-tree=...) to find subcommand.
	subIdx := -1
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "-C" || a == "-c" || a == "--git-dir" || a == "--work-tree" || a == "--namespace" {
			i++ // -c core.hooksPath= is judged with the other settings (gitSettings)
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		subIdx = i
		break
	}

	if !disabled["git-no-verify"] {
		envHooks := false // GIT_CONFIG_KEY_<n>=core.hooksPath is git -c by the environment
		for k, v := range assigns {
			envHooks = envHooks || strings.HasPrefix(strings.ToUpper(k), "GIT_CONFIG_KEY_") && strings.EqualFold(strings.TrimSpace(v), "core.hooksPath")
		}
		if assigns["HUSKY"] == "0" || assigns["LEFTHOOK"] == "0" || envHooks ||
			strings.Contains(strings.ToLower(assigns["GIT_CONFIG_PARAMETERS"]), "hookspath") {
			out = append(out, &ruleFinding{
				RuleID:    "git-no-verify",
				Reason:    "environment hook-bypass variables (HUSKY=0 / LEFTHOOK=0 / hooksPath) are blocked",
				ActionKey: "git:env-bypass",
			})
		}
	}

	if subIdx < 0 {
		return out
	}
	sub := strings.ToLower(args[subIdx])
	rest := args[subIdx+1:]

	if !disabled["git-no-verify"] && (sub == "commit" || sub == "push" || sub == "merge" || sub == "cherry-pick" || sub == "am" || sub == "rebase") {
		for _, a := range rest {
			if a == "--" {
				break
			}
			if a == "--no-verify" || (sub == "commit" && shortFlagClusterHas(a, 'n', "mFCctuS")) {
				out = append(out, &ruleFinding{
					RuleID:    "git-no-verify",
					Reason:    fmt.Sprintf("git %s with %q bypasses repository safety hooks", sub, a),
					ActionKey: "git:" + sub + ":no-verify",
				})
			}
		}
	}

	// git-gate finds its trust ledger through these variables: set on a git command that runs hooks, they point
	// the gate at a ledger the caller wrote, which skips its checks as surely as --no-verify. (Set by an earlier
	// export, they are not seen: SECURITY.md limit 7.)
	if !disabled["git-no-verify"] && gitRunsHooks[sub] {
		for k := range assigns {
			if _, ok := opskitDirVars[strings.ToUpper(k)]; ok {
				out = append(out, &ruleFinding{
					RuleID:    "git-no-verify",
					Reason:    fmt.Sprintf("git %s with %s set inline points git-gate at another trust ledger, which bypasses its checks", sub, k),
					ActionKey: "git:" + sub + ":env-redirect",
				})
				break
			}
		}
	}

	if sub == "push" {
		protected := protectedBranchSet(pol)
		if !disabled["git-force-push"] {
			// After "--" every word is a refspec: its options are over, a "+" or an empty source still counts.
			refspecsOnly := false
			for _, a := range rest {
				if a == "--" && !refspecsOnly {
					refspecsOnly = true
					continue
				}
				if !refspecsOnly && (gitLongOption(a, pushForceOptions) || shortFlagClusterHas(a, 'f', "o")) {
					out = append(out, &ruleFinding{
						RuleID:    "git-force-push",
						Reason:    fmt.Sprintf("force/mirror git push (%s) can overwrite shared history", a),
						ActionKey: "git:push:force",
					})
				}
				if !refspecsOnly && (gitLongOption(a, []string{"delete"}) || shortFlagClusterHas(a, 'd', "o")) {
					for _, target := range rest {
						if protected[normalizeBranchRef(target)] {
							out = append(out, &ruleFinding{
								RuleID:    "git-force-push",
								Reason:    fmt.Sprintf("deleting protected branch %q via git push is blocked", target),
								ActionKey: "git:push:delete:" + normalizeBranchRef(target),
							})
						}
					}
				}
				if strings.HasPrefix(a, "+") && len(a) > 1 {
					out = append(out, &ruleFinding{
						RuleID:    "git-force-push",
						Reason:    fmt.Sprintf("forced refspec %q can overwrite remote history", a),
						ActionKey: "git:push:force",
					})
				}
				if strings.HasPrefix(a, ":") && protected[normalizeBranchRef(a[1:])] {
					out = append(out, &ruleFinding{
						RuleID:    "git-force-push",
						Reason:    fmt.Sprintf("deleting protected branch via refspec %q is blocked", a),
						ActionKey: "git:push:delete:" + normalizeBranchRef(a[1:]),
					})
				}
			}
		}
		if !disabled["git-protected-push"] && !pol.AllowDirectMain {
			for _, a := range rest {
				if strings.HasPrefix(a, "-") {
					continue
				}
				dest := a
				if _, rhs, ok := strings.Cut(a, ":"); ok {
					dest = rhs
				}
				normDest := normalizeBranchRef(dest)
				if protected[normDest] {
					out = append(out, &ruleFinding{
						RuleID:    "git-protected-push",
						Reason:    fmt.Sprintf("direct push to protected branch %q is blocked (allow_direct_main=false)", normDest),
						ActionKey: "git:push:protected:" + normDest,
					})
				}
			}
		}
	}

	if !disabled["git-destructive-worktree"] {
		if f := evaluateGitDestructiveWorktree(sub, rest); f != nil {
			out = append(out, f)
		}
	}

	return out
}

// pushForceOptions are the git push options that let a push overwrite or remove what the remote holds:
// --force-if-includes only narrows a lease, but is refused as before.
var pushForceOptions = []string{"force", "force-with-lease", "force-if-includes", "mirror", "prune"}

// gitLongOption reports a long option of a git command that is one of names, with or without "=value", or an
// abbreviation of one: git accepts any unique prefix of a long option, and refuses an ambiguous one, so refusing
// every prefix refuses nothing git would run another way.
func gitLongOption(a string, names []string) bool {
	opt, ok := strings.CutPrefix(a, "--")
	if !ok {
		return false
	}
	opt, _, _ = strings.Cut(opt, "=")
	if opt == "" {
		return false
	}
	for _, n := range names {
		if strings.HasPrefix(n, opt) {
			return true
		}
	}
	return false
}

// forcedPushSetting reports a git setting that makes a later push overwrite or remove what the remote holds: a
// remote's push refspec with a leading "+", or the remote set to mirror.
func forcedPushSetting(key, value string) (string, bool) {
	k := strings.ToLower(key)
	if !strings.HasPrefix(k, "remote.") {
		return "", false
	}
	switch {
	case strings.HasSuffix(k, ".push") && strings.HasPrefix(strings.TrimSpace(value), "+"):
		return fmt.Sprintf("forced refspec %q can overwrite remote history", value), true
	case strings.HasSuffix(k, ".mirror") && gitBoolTrue(value):
		return fmt.Sprintf("force/mirror git push (%s=%s) can overwrite shared history", key, value), true
	}
	return "", false
}

// gitBoolTrue reports a git boolean value that means true. Only "key=value" settings are read here, and git reads
// an empty value ("key=") as false; a key with no "=" at all, which git reads as true, is not read (SECURITY.md).
func gitBoolTrue(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "true", "yes", "on", "1":
		return true
	}
	return false
}

func evaluateGitDestructiveWorktree(sub string, rest []string) *ruleFinding {
	switch sub {
	case "switch":
		for _, a := range rest {
			if a == "--" {
				break
			}
			if gitLongOption(a, []string{"force", "discard-changes"}) || shortFlagClusterHas(a, 'f', "cC") {
				return &ruleFinding{
					RuleID:    "git-destructive-worktree",
					Reason:    fmt.Sprintf("git switch %s discards uncommitted working tree changes", a),
					ActionKey: "git:switch:force",
				}
			}
		}
	case "worktree":
		if len(rest) == 0 || !strings.EqualFold(rest[0], "remove") {
			break
		}
		for _, a := range rest[1:] {
			if a == "--" {
				break
			}
			if gitLongOption(a, []string{"force"}) || shortFlagClusterHas(a, 'f', "") {
				return &ruleFinding{
					RuleID:    "git-destructive-worktree",
					Reason:    "git worktree remove --force discards the uncommitted changes and untracked files of that worktree",
					ActionKey: "git:worktree:remove-force",
				}
			}
		}
	case "read-tree":
		update, reset := false, false
		for _, a := range rest {
			if a == "--" {
				break
			}
			update = update || a == "-u"
			reset = reset || gitLongOption(a, []string{"reset"})
		}
		if update && reset {
			return &ruleFinding{
				RuleID:    "git-destructive-worktree",
				Reason:    "git read-tree -u --reset overwrites uncommitted working tree changes",
				ActionKey: "git:read-tree:reset",
			}
		}
	case "reset":
		for _, a := range rest {
			if a == "--" {
				break
			}
			if a == "--hard" || a == "--merge" {
				return &ruleFinding{
					RuleID:    "git-destructive-worktree",
					Reason:    fmt.Sprintf("git reset %s discards uncommitted working tree changes", a),
					ActionKey: "git:reset:" + strings.TrimPrefix(a, "--"),
				}
			}
		}
	case "checkout":
		sawDashDash := false
		for i := 0; i < len(rest); i++ {
			a := rest[i]
			if a == "--" {
				sawDashDash = true
				break
			}
			if a == "-b" || a == "-B" || a == "--orphan" || a == "--conflict" {
				i++
				continue
			}
			if a == "--force" || shortFlagClusterHas(a, 'f', "bB") {
				return &ruleFinding{
					RuleID:    "git-destructive-worktree",
					Reason:    fmt.Sprintf("git checkout %s discards uncommitted working tree changes", a),
					ActionKey: "git:checkout:force",
				}
			}
			if !strings.HasPrefix(a, "-") && path.Clean(strings.ReplaceAll(a, `\`, `/`)) == "." {
				return &ruleFinding{
					RuleID:    "git-destructive-worktree",
					Reason:    "git checkout . overwrites working tree changes",
					ActionKey: "git:checkout:dot",
				}
			}
		}
		if sawDashDash {
			return &ruleFinding{
				RuleID:    "git-destructive-worktree",
				Reason:    "git checkout -- <path> discards uncommitted working tree changes",
				ActionKey: "git:checkout:pathspec",
				Guidance:  "use 'git show <ref>:<path> > <path>' to restore an absent file, or request a human-TTY 'opskit override' to overwrite tracked files.",
			}
		}
	case "restore":
		hasStaged := false
		hasWorktree := false
		hasHelp := false
		for i := 0; i < len(rest); i++ {
			a := rest[i]
			if a == "--" {
				break
			}
			if a == "-h" || a == "--help" || a == "--version" {
				hasHelp = true
				continue
			}
			if a == "-s" || a == "--source" || a == "--conflict" {
				i++
				continue
			}
			if a == "--staged" {
				hasStaged = true
				continue
			}
			if a == "--worktree" {
				hasWorktree = true
				continue
			}
			if shortFlagClusterHas(a, 'S', "s") {
				hasStaged = true
			}
			if shortFlagClusterHas(a, 'W', "s") {
				hasWorktree = true
			}
		}
		if !hasHelp && len(rest) > 0 && (hasWorktree || !hasStaged) {
			return &ruleFinding{
				RuleID:    "git-destructive-worktree",
				Reason:    "git restore overwrites uncommitted working tree files (use --staged / -S to unstage only)",
				ActionKey: "git:restore:worktree",
			}
		}
	case "clean":
		hasForce := false
		hasDryRun := false
		for i := 0; i < len(rest); i++ {
			a := rest[i]
			if a == "--" {
				break
			}
			if a == "-e" || a == "--exclude" {
				i++
				continue
			}
			if a == "--force" || shortFlagClusterHas(a, 'f', "e") {
				hasForce = true
			}
			if a == "--dry-run" || shortFlagClusterHas(a, 'n', "e") {
				hasDryRun = true
			}
		}
		if hasForce && !hasDryRun {
			return &ruleFinding{
				RuleID:    "git-destructive-worktree",
				Reason:    "git clean -f permanently deletes untracked files (pass -n/--dry-run to preview)",
				ActionKey: "git:clean:force",
			}
		}
	case "stash":
		for _, a := range rest {
			if a == "--" {
				break
			}
			if strings.HasPrefix(a, "-") {
				continue
			}
			subAction := strings.ToLower(a)
			if subAction == "drop" || subAction == "clear" {
				return &ruleFinding{
					RuleID:    "git-destructive-worktree",
					Reason:    fmt.Sprintf("git stash %s permanently discards stashed changes", subAction),
					ActionKey: "git:stash:" + subAction,
				}
			}
			break
		}
	case "branch":
		hasDelete := false
		hasForce := false
		for _, a := range rest {
			if a == "--" {
				break
			}
			if shortFlagClusterHas(a, 'D', "") {
				hasDelete = true
				hasForce = true
				continue
			}
			if a == "--delete" || shortFlagClusterHas(a, 'd', "") {
				hasDelete = true
			}
			if a == "--force" || shortFlagClusterHas(a, 'f', "") {
				hasForce = true
			}
		}
		if hasDelete && hasForce {
			return &ruleFinding{
				RuleID:    "git-destructive-worktree",
				Reason:    "git branch -D / -d -f force-deletes a branch without merge verification",
				ActionKey: "git:branch:delete-force",
			}
		}
	}
	return nil
}

func protectedBranchSet(pol formats.PolicyConfig) map[string]bool {
	set := map[string]bool{
		"main":   true,
		"master": true,
	}
	for _, b := range pol.ProtectedBranches {
		if norm := normalizeBranchRef(b); norm != "" {
			set[norm] = true
		}
	}
	return set
}

func normalizeBranchRef(ref string) string {
	trimmed := strings.TrimSpace(strings.TrimPrefix(ref, "+"))
	trimmed = strings.TrimPrefix(trimmed, "refs/heads/")
	return trimmed
}

func shortFlagClusterHas(arg string, needle byte, stopWithVal string) bool {
	if !strings.HasPrefix(arg, "-") || strings.HasPrefix(arg, "--") || len(arg) < 2 {
		return false
	}
	flags := arg[1:]
	for i := 0; i < len(flags); i++ {
		ch := flags[i]
		if ch == needle {
			return true
		}
		if strings.IndexByte(stopWithVal, ch) >= 0 {
			return false
		}
	}
	return false
}
