package syncer

import (
	"fmt"
	"strings"
	"text/tabwriter"

	"github.com/hive-controls/ops-kit/internal/atomicfile"
)

const (
	diffContextLines  = 3
	maxLCSMatrixCells = 250000

	// DefaultMaxCreateDiffLines caps newly created file bodies in default `opskit sync --diff`
	// output unless --diff-full is requested.
	DefaultMaxCreateDiffLines = 40
)

// DiffOptions configures summary or truncated unified diff rendering for sync plans.
type DiffOptions struct {
	StatOnly       bool
	NameOnly       bool
	MaxCreateLines int
}

// RenderPlanDiff renders full unified diffs for all create, heal, and prune items in a PlanResult,
// reading current disk bytes for comparison and noting if disk drifted from ExpectedSHA256.
func RenderPlanDiff(items []PlanItem) string {
	return RenderPlanDiffWithOptions(items, DiffOptions{})
}

// RenderPlanDiffWithOptions renders planned create, heal, and prune items according to opts:
//   - NameOnly: changed file paths only (one per line)
//   - StatOnly: per-file A/M/D +ins -del summary plus totals
//   - default: unified diffs, capping ActionCreate bodies at MaxCreateLines when > 0
func RenderPlanDiffWithOptions(items []PlanItem, opts DiffOptions) string {
	if opts.NameOnly {
		var names []string
		for _, it := range items {
			label, ok := diffablePlanItemLabel(it)
			if !ok {
				continue
			}
			oldBytes, err := readDiffOldBytes(it)
			if err != nil {
				names = append(names, label)
				continue
			}
			newBytes := diffNewBytes(it)
			if ins, del := countDiffLines(oldBytes, newBytes); ins == 0 && del == 0 {
				continue
			}
			names = append(names, label)
		}
		if len(names) == 0 {
			return ""
		}
		return strings.Join(names, "\n") + "\n"
	}

	if opts.StatOnly {
		var sb strings.Builder
		tw := tabwriter.NewWriter(&sb, 0, 4, 2, ' ', 0)
		var totalFiles, totalIns, totalDel int
		for _, it := range items {
			label, ok := diffablePlanItemLabel(it)
			if !ok {
				continue
			}
			status := planActionStatCode(it.Action)
			oldBytes, err := readDiffOldBytes(it)
			if err != nil {
				fmt.Fprintf(tw, "%s\t?\t%s (diff unavailable: %v)\n", status, label, err)
				totalFiles++
				continue
			}
			newBytes := diffNewBytes(it)
			ins, del := countDiffLines(oldBytes, newBytes)
			if ins == 0 && del == 0 {
				continue
			}
			fmt.Fprintf(tw, "%s\t+%d -%d\t%s\n", status, ins, del, label)
			totalFiles++
			totalIns += ins
			totalDel += del
		}
		if totalFiles == 0 {
			return ""
		}
		_ = tw.Flush()
		fmt.Fprintf(&sb, "%d file(s) changed, +%d -%d\n", totalFiles, totalIns, totalDel)
		return sb.String()
	}

	var parts []string
	for _, it := range items {
		label, ok := diffablePlanItemLabel(it)
		if !ok {
			continue
		}
		var oldBytes []byte
		var driftNote string
		if snap, err := atomicfile.ReadSnapshot(it.Path); err == nil && snap.Exists {
			oldBytes = snap.Bytes
			if it.Change.ExpectedSHA256 != "" && snap.SHA256 != it.Change.ExpectedSHA256 {
				driftNote = "# note: target modified on disk since plan computation\n"
			}
		} else if err != nil {
			parts = append(parts, fmt.Sprintf("--- %s\n+++ %s\n# diff unavailable: %v\n", label, label, err))
			continue
		}

		newBytes := diffNewBytes(it)
		var d string
		if opts.MaxCreateLines > 0 && it.Action == ActionCreate && len(oldBytes) == 0 && !it.Change.Delete {
			d = renderCreateDiffCapped(label, newBytes, opts.MaxCreateLines)
		} else {
			d = RenderUnifiedDiff(label, oldBytes, newBytes)
		}
		if d != "" {
			parts = append(parts, driftNote+d)
		}
	}
	return strings.Join(parts, "\n")
}

func diffablePlanItemLabel(it PlanItem) (string, bool) {
	switch it.Action {
	case ActionCreate, ActionHeal, ActionPrune:
	default:
		return "", false
	}
	if strings.TrimSpace(it.Path) == "" || it.Change.NoOp {
		return "", false
	}
	label := strings.TrimSpace(it.LockKey)
	if label == "" {
		label = it.Path
	}
	return label, true
}

func readDiffOldBytes(it PlanItem) ([]byte, error) {
	snap, err := atomicfile.ReadSnapshot(it.Path)
	if err != nil {
		return nil, err
	}
	if !snap.Exists {
		return nil, nil
	}
	return snap.Bytes, nil
}

func diffNewBytes(it PlanItem) []byte {
	if it.Change.Delete {
		return nil
	}
	return it.Change.NewContent
}

func planActionStatCode(action ActionKind) string {
	switch action {
	case ActionCreate:
		return "A"
	case ActionPrune:
		return "D"
	default:
		return "M"
	}
}

func countDiffLines(oldBytes, newBytes []byte) (ins, del int) {
	oldLines := splitDiffLines(oldBytes)
	newLines := splitDiffLines(newBytes)
	if len(oldLines) == 0 {
		return len(newLines), 0
	}
	if len(newLines) == 0 {
		return 0, len(oldLines)
	}
	for _, op := range computeDiffOps(oldLines, newLines) {
		switch op.kind {
		case '+':
			ins++
		case '-':
			del++
		}
	}
	return ins, del
}

func renderCreateDiffCapped(label string, newBytes []byte, maxLines int) string {
	newLines := splitDiffLines(newBytes)
	if len(newLines) == 0 {
		return ""
	}
	if maxLines <= 0 || len(newLines) <= maxLines {
		return RenderUnifiedDiff(label, nil, newBytes)
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "--- /dev/null\n+++ b/%s\n@@ -0,0 +1,%d @@\n", label, len(newLines))
	for i := 0; i < maxLines; i++ {
		fmt.Fprintf(&sb, "+%s\n", newLines[i])
	}
	fmt.Fprintf(&sb, "... (+%d more lines; pass --diff-full for full new-file bodies)\n", len(newLines)-maxLines)
	return sb.String()
}

// RenderUnifiedDiff computes a deterministic unified diff with 3 context lines
// between oldBytes (nil for create) and newBytes (nil for delete).
func RenderUnifiedDiff(label string, oldBytes, newBytes []byte) string {
	oldLines := splitDiffLines(oldBytes)
	newLines := splitDiffLines(newBytes)

	oldHeader := "a/" + label
	if len(oldLines) == 0 {
		oldHeader = "/dev/null"
	}
	newHeader := "b/" + label
	if len(newLines) == 0 {
		newHeader = "/dev/null"
	}

	ops := computeDiffOps(oldLines, newLines)
	hasChange := false
	for _, op := range ops {
		if op.kind != '=' {
			hasChange = true
			break
		}
	}
	if !hasChange {
		return ""
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "--- %s\n+++ %s\n", oldHeader, newHeader)

	type hunkRange struct {
		startOp int
		endOp   int
	}
	var hunks []hunkRange
	i := 0
	for i < len(ops) {
		if ops[i].kind == '=' {
			i++
			continue
		}
		start := i - diffContextLines
		if start < 0 {
			start = 0
		}
		end := i
		for end < len(ops) {
			if ops[end].kind != '=' {
				end++
				continue
			}
			// Check whether the unchanged gap is short enough (<= 2*diffContextLines) to merge with next change.
			eqEnd := end
			for eqEnd < len(ops) && ops[eqEnd].kind == '=' {
				eqEnd++
			}
			if eqEnd < len(ops) && eqEnd-end <= diffContextLines*2 {
				end = eqEnd
				continue
			}
			end += diffContextLines
			if end > eqEnd {
				end = eqEnd
			}
			break
		}
		hunks = append(hunks, hunkRange{startOp: start, endOp: end})
		i = end
	}

	for _, h := range hunks {
		var oldCount, newCount int
		firstOld, firstNew := -1, -1
		for idx := h.startOp; idx < h.endOp; idx++ {
			op := ops[idx]
			if op.kind == '=' || op.kind == '-' {
				if firstOld < 0 {
					firstOld = op.oldLine
				}
				oldCount++
			}
			if op.kind == '=' || op.kind == '+' {
				if firstNew < 0 {
					firstNew = op.newLine
				}
				newCount++
			}
		}
		oldStart := firstOld + 1
		if oldCount == 0 {
			oldStart = firstNew
			if oldStart < 0 {
				oldStart = 0
			}
		}
		newStart := firstNew + 1
		if newCount == 0 {
			newStart = firstOld
			if newStart < 0 {
				newStart = 0
			}
		}
		fmt.Fprintf(&sb, "@@ -%d,%d +%d,%d @@\n", oldStart, oldCount, newStart, newCount)
		for idx := h.startOp; idx < h.endOp; idx++ {
			op := ops[idx]
			fmt.Fprintf(&sb, "%c%s\n", op.kind, op.text)
		}
	}
	return sb.String()
}

type diffOp struct {
	kind    byte // '=', '-', '+'
	text    string
	oldLine int
	newLine int
}

func splitDiffLines(raw []byte) []string {
	if len(raw) == 0 {
		return nil
	}
	norm := strings.ReplaceAll(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\r", "\n")
	norm = strings.TrimSuffix(norm, "\n")
	if norm == "" && len(raw) == 0 {
		return nil
	}
	return strings.Split(norm, "\n")
}

func computeDiffOps(oldLines, newLines []string) []diffOp {
	prefix := 0
	for prefix < len(oldLines) && prefix < len(newLines) && oldLines[prefix] == newLines[prefix] {
		prefix++
	}
	suffix := 0
	for suffix < len(oldLines)-prefix && suffix < len(newLines)-prefix &&
		oldLines[len(oldLines)-1-suffix] == newLines[len(newLines)-1-suffix] {
		suffix++
	}

	var ops []diffOp
	for i := 0; i < prefix; i++ {
		ops = append(ops, diffOp{kind: '=', text: oldLines[i], oldLine: i, newLine: i})
	}

	midOld := oldLines[prefix : len(oldLines)-suffix]
	midNew := newLines[prefix : len(newLines)-suffix]
	if len(midOld)*len(midNew) > maxLCSMatrixCells {
		for i, line := range midOld {
			ops = append(ops, diffOp{kind: '-', text: line, oldLine: prefix + i, newLine: prefix})
		}
		for j, line := range midNew {
			ops = append(ops, diffOp{kind: '+', text: line, oldLine: len(oldLines) - suffix, newLine: prefix + j})
		}
	} else {
		m, n := len(midOld), len(midNew)
		dp := make([][]int, m+1)
		for i := range dp {
			dp[i] = make([]int, n+1)
		}
		for i := m - 1; i >= 0; i-- {
			for j := n - 1; j >= 0; j-- {
				if midOld[i] == midNew[j] {
					dp[i][j] = dp[i+1][j+1] + 1
				} else if dp[i+1][j] >= dp[i][j+1] {
					dp[i][j] = dp[i+1][j]
				} else {
					dp[i][j] = dp[i][j+1]
				}
			}
		}
		i, j := 0, 0
		for i < m && j < n {
			if midOld[i] == midNew[j] {
				ops = append(ops, diffOp{kind: '=', text: midOld[i], oldLine: prefix + i, newLine: prefix + j})
				i++
				j++
			} else if dp[i+1][j] >= dp[i][j+1] {
				ops = append(ops, diffOp{kind: '-', text: midOld[i], oldLine: prefix + i, newLine: prefix + j})
				i++
			} else {
				ops = append(ops, diffOp{kind: '+', text: midNew[j], oldLine: prefix + i, newLine: prefix + j})
				j++
			}
		}
		for i < m {
			ops = append(ops, diffOp{kind: '-', text: midOld[i], oldLine: prefix + i, newLine: prefix + j})
			i++
		}
		for j < n {
			ops = append(ops, diffOp{kind: '+', text: midNew[j], oldLine: prefix + i, newLine: prefix + j})
			j++
		}
	}

	tailOldStart := len(oldLines) - suffix
	tailNewStart := len(newLines) - suffix
	for k := 0; k < suffix; k++ {
		ops = append(ops, diffOp{
			kind:    '=',
			text:    oldLines[tailOldStart+k],
			oldLine: tailOldStart + k,
			newLine: tailNewStart + k,
		})
	}
	return ops
}
