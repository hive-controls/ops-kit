#!/usr/bin/env bash
# Throwaway (not for merging): breaks each fix of fix/floor-refusals once, in the tree it runs in, and names the tests
# that fail. Each file is copied back after its break and checked equal. Usage: breaks.sh [name-regex]
set +e -uo pipefail
only=${1:-.}
tmp=${RUNNER_TEMP:-${TMPDIR:-/tmp}}/brk-orig
all='./internal/policy/ ./internal/hookrt/ ./internal/paths/'
survived=0
brk() {
  name=$1 file=$2 expr=$3 pkgs=${4:-$all}
  echo "$name" | grep -Eq "$only" || return 0
  cp "$file" "$tmp"
  perl -0pi -e "$expr" "$file"
  if cmp -s "$file" "$tmp"; then echo "BREAK $name: NOT APPLIED"; survived=1; return; fi
  if [ -n "${DRY:-}" ]; then go test -count=1 -run "^$" ./internal/policy/ ./internal/paths/ ./internal/hookrt/ >/dev/null 2>&1; r=$?; cp "$tmp" "$file"; [ $r = 0 ] && echo "BREAK $name: applies, builds" || echo "BREAK $name: applies, DOES NOT BUILD"; return; fi
  out=$(go test -count=1 -skip 'TestRecordedNetsArePresent$' $pkgs 2>&1)
  cp "$tmp" "$file"
  cmp -s "$file" "$tmp" || { echo "RESTORE FAILED $name"; exit 3; }
  if echo "$out" | grep -Eq '(setup failed|build failed|\[build failed\])'; then echo "BREAK $name: DID NOT BUILD"; echo "$out" | head -5; survived=1; return; fi
  fails=$(echo "$out" | grep -E '^\s*--- FAIL' | sed 's/ (.*//; s/^ *--- FAIL: //' | sort -u | tr '\n' ' ')
  if [ -z "$fails" ]; then echo "BREAK $name: SURVIVED"; survived=1; else echo "BREAK $name: CAUGHT by $fails"; fi
}
# brk2: one break made of two edits, for a fix held twice (main's own line and the added phase's copy of it).
brk2() {
  name=$1 f2=$4 e2=$5
  echo "$name" | grep -Eq "$only" || return 0
  cp "$f2" "$tmp.2"; perl -0pi -e "$e2" "$f2"
  if cmp -s "$f2" "$tmp.2"; then echo "BREAK $name: NOT APPLIED (second edit)"; survived=1; return; fi
  brk "$1" "$2" "$3"
  cp "$tmp.2" "$f2"; cmp -s "$f2" "$tmp.2" || { echo "RESTORE FAILED $name (second edit)"; exit 3; }
}
G=internal/policy/guardfiles.go R=internal/policy/rules.go A=internal/policy/added.go PJ=internal/policy/powershell_judge.go
# The earlier rounds' breaks, pointed at where the code is now.
brk psspell-never-set $PJ 's/s\.psSpell = true/s.psSpell = false/'
brk second-reading-off $G 's/return \[\]string\{p, strings\.ReplaceAll\(p, `\\`, "\/"\)\}/return []string{p}/'
brk first-reading-off $G 's/return \[\]string\{p, strings\.ReplaceAll\(p, `\\`, "\/"\)\}/return []string{strings.ReplaceAll(p, `\\`, "\/")}/'
brk cd-one-reading $G 's/for _, t := range s\.pathReadings\(target\) \{/for _, t := range []string{target} {/'
brk delete-one-reading $R 's/for _, r := range s\.pathReadings\(target\) \{/for _, r := range []string{target} {/'
brk glob-one-reading $G 's/readings := s\.pathReadings\(alt\)/readings := []string{alt}/'
brk judgeread-one-reading $G 's/for _, r := range s\.pathReadings\(p\) \{\n\t\tif what, ok := s\.judgeReadAs/for _, r := range []string{p} {\n\t\tif what, ok := s.judgeReadAs/'
brk judgewrite-one-reading $G 's/for _, p := range s\.pathReadings\(w\.path\) \{/for _, p := range []string{w.path} {/'
brk configenv-takes-any-word $R 's/if strings\.HasPrefix\(kv, "-"\) \|\| !strings\.Contains\(kv, "="\) \{/if false {/'
brk configenv-value-read $R 's/if g\.fromEnv \{\n\t\t\t\tcontinue/if false {\n\t\t\t\tcontinue/'
brk t1-ln-sources-off $G 's/links = norm == "ln" \|\| norm == "link" \|\| norm == "cp" && cpLinks\(args\)/links = false/'
brk t1-cplinks-off $G 's/func cpLinks\(args \[\]string\) bool \{/func cpLinks(args []string) bool {\n\treturn false/'
brk t1-mklink-target-off $G 's/out = append\(out, linkedNames\(p, link\)\.\.\.\)/_ = p/'
brk t1-fsutil-off $G 's/strings\.EqualFold\(args\[0\], "hardlink"\)/false/'
brk t1-newitem-value-off $PJ 's/linkItem := name == "new-item" && psNewItemMakesLink\(words, env\)/linkItem := false \&\& psNewItemMakesLink(words, env)/'
brk t1-symlink-relative-off $G 's/for _, dir := range \[\]string\{path\.Dir\(l\), l\} \{/for _, dir := range []string{l}[:0] {/'
brk t2-overrides-folder-off $G 's/\(w\.creates \|\| w\.linked \|\| !w\.expanded\) && s\.isOverridesFolder\(baseDir, p\)/false/'
brk t2-glob-rule-off $G 's/\(w\.creates \|\| w\.linked \|\| !w\.expanded\) && //'
# This round's.
brk M1-main-budget-spent-and-no-reresolve $G 's/(\tif !s\.extra \{ \/\/ main.s judgement[^\n]*\n)/$1\t\tfor _, w := range s.writes(norm, args, baseDir) {\n\t\t\t_ = s.resolved(baseDir, w.path+"x")\n\t\t}\n/; s/(\tif s\.extra && \(r\.Reason == paths\.ReasonBudget \|\| r\.Reason == paths\.ReasonDeadline\) \{\n\t\ts\.x\.unfinished = true\n\t\})/\tif !s.extra \&\& (r.Reason == paths.ReasonBudget || r.Reason == paths.ReasonDeadline) {\n\t\ts.phase().mainRes[key] = strings.TrimRight(r.Lexical, "\/")\n\t}\n$1/'
brk M1-main-budget-spent-alone $G 's/(\tif !s\.extra \{ \/\/ main.s judgement[^\n]*\n)/$1\t\tfor _, w := range s.writes(norm, args, baseDir) {\n\t\t\t_ = s.resolved(baseDir, w.path+"x")\n\t\t}\n/'
brk M3-second-names-in-ops $G 's/opsSecond = append\(opsSecond, sec\.\.\.\)/ops = append(ops, sec...)/'
brk M3-main-reads-second $G 's/if s\.extra && s\.psSpell && !s\.overBudget && runtime/if s.psSpell \&\& !s.overBudget \&\& runtime/; s/opsSecond = append\(opsSecond, sec\.\.\.\)/ops = append(ops, sec...)/'
brk X13-cd-mark-forgotten $G 's/s\.cwdInDataDir = s\.cwdInDataDir \|\| r == dd/s.cwdInDataDir = r == dd/'
brk2 X13-cd-mark-forgotten-both $G 's/s\.cwdInDataDir = s\.cwdInDataDir \|\| r == dd/s.cwdInDataDir = r == dd/' $A 's/st\.cwdInDataDir \|\| x\.inDataDir/st.cwdInDataDir/'
brk value-glob-off $G 's/first, second := s\.expandNames\(baseDir, t\) \/\/ a glob target names each file it matches/first, second := []expName{{path: t}}, []string(nil)/'
brk N4-hookspath-case $R 's/strings\.EqualFold\(g\.name, "core\.hooksPath"\)/g.name == "core.hooksPath"/'
brk B-reresolve-off $G 's/(\tif s\.extra && \(r\.Reason == paths\.ReasonBudget \|\| r\.Reason == paths\.ReasonDeadline\) \{\n\t\ts\.x\.unfinished = true\n\t\})/\tif !s.extra \&\& (r.Reason == paths.ReasonBudget || r.Reason == paths.ReasonDeadline) {\n\t\ts.phase().mainRes[key] = strings.TrimRight(r.Lexical, "\/")\n\t}\n$1/'
brk B-refusal-off $A 's/if x\.refuse && !s\.overBudget \{/if false \&\& x.refuse \&\& !s.overBudget {/'
brk C-memo-off $A 's/if r, ok := x\.judged\[k\]; ok \{/if r, ok := x.judged[k]; ok \&\& false {/'
brk C-cap-off $A 's/if x\.paths >= addedMaxPaths \|\|/if x.paths >= 1<<30 ||/; s/left := addedMaxPaths - x\.paths/left := 1 << 30/; s/left := addedMaxPaths - s\.x\.paths/left := 1 << 30/'
brk C-words-off $G 's/if s\.overCapByWords\(norm, args\) \{/if false \&\& s.overCapByWords(norm, args) {/'
brk C-repeat-skip-off $G 's/case s\.extra && last\[a\] != i &&/case false \&\& s.extra \&\& last[a] != i \&\&/'
brk C-early-off $G 's/if s\.overCap\(baseDir, ws, reads\) \{/if false \&\& s.overCap(baseDir, ws, reads) {/; s/if s\.overCapByWords\(norm, args\) \{/if false \&\& s.overCapByWords(norm, args) {/'
brk C-glob-cache-off $G 's/\ts\.phase\(\)\.globs\[pattern\] = matches \/\/ the added/\tif !s.extra {\n\t\ts.phase().globs[pattern] = matches\n\t} \/\/ the added/'
brk C-charge-off $G 's/return s\.spend\(psCostWord \* n\)/return !s.overBudget/'
brk X3-link-as-folder-off $G 's/for _, dir := range \[\]string\{path\.Dir\(l\), l\} \{/for _, dir := range []string{path.Dir(l)} {/'
brk X4-type-alias-off $PJ 's/!strings\.HasPrefix\("itemtype", p\) && !strings\.HasPrefix\("type", p\)/!strings.HasPrefix("itemtype", p)/'
brk X5-value-prefix-off $PJ 's/len\(p\) >= 2 && strings\.HasPrefix\("value", p\)/p == "value"/'
brk X9-fsutil-new-name-off $G 's/\t\t\tadd\(args\[2\], true\)\n/\t\t\t_ = args[2]\n/'
brk X12-text-check-off $G 's/if text == "~\/\.opskit" \{/if false \&\& text == "~\/.opskit" {/'
brk D-braces-as-glob $G 's/listed\[e\.path\] = listed\[e\.path\] \|\| e\.listed$/listed[e.path] = listed[e.path] || e.listed || e.path != a/m'
brk D-destination-name-off $G 's/if destination != "" && \(norm == "copy-item"/if false \&\& destination != "" \&\& (norm == "copy-item"/'
brk D-rename-folder-off $G 's/if strings\.HasPrefix\(norm, "ren"\) && len\(srcs\) == 1/if false \&\& len(srcs) == 1/'
brk D-cp-prefix-off $G 's/len\(a\) >= len\("--l"\) && strings\.HasPrefix\("--link", a\) \|\| len\(a\) >= len\("--sy"\) && strings\.HasPrefix\("--symbolic-link", a\)/a == "--link" || a == "--symbolic-link"/'
[ -z "${CI:-}" ] || git diff --exit-code -- "*.go" >/dev/null || { echo "TREE CHANGED"; exit 3; }
exit $survived
