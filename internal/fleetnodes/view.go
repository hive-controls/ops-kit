package fleetnodes

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/redact"
)

// StaleAfter is how old an inventory may be before it is stale: twice the
// longest interval between a daemon's pushes (ADR-0007 Decision 6.4).
const StaleAfter = 2 * cockpitapi.InventoryMaxPushInterval

// ClockTolerance is how far in the future a server timestamp may be, against
// this machine's clock, before the age is reported as "clock differs".
const ClockTolerance = 5 * time.Minute

// NotReported is shown for a field the machine has not reported.
const NotReported = "not reported"

// Age is a server timestamp compared with the local clock.
type Age struct {
	// State is one of the Age* values.
	State string
	Since time.Duration // valid when State is AgeKnown
}

// Age states.
const (
	AgeAbsent      = "absent"        // the field is empty
	AgeUnreadable  = "unreadable"    // the field is not an RFC 3339 timestamp
	AgeClockDiffer = "clock-differs" // dated in the future beyond ClockTolerance
	AgeKnown       = "known"
)

// AgeOf compares an RFC 3339 timestamp with now. A timestamp ahead of now by no
// more than ClockTolerance is age zero; further ahead it is AgeClockDiffer, so
// no negative or zero age is ever shown for it.
func AgeOf(ts string, now time.Time) Age {
	ts = strings.TrimSpace(ts)
	if ts == "" {
		return Age{State: AgeAbsent}
	}
	t, err := time.Parse(time.RFC3339, ts)
	if err != nil {
		return Age{State: AgeUnreadable}
	}
	d := now.Sub(t)
	if d < -ClockTolerance {
		return Age{State: AgeClockDiffer}
	}
	if d < 0 {
		d = 0
	}
	return Age{State: AgeKnown, Since: d}
}

// Text renders the age: "5m ago", "not reported", "clock differs".
func (a Age) Text() string {
	switch a.State {
	case AgeAbsent:
		return NotReported
	case AgeUnreadable:
		return "unreadable timestamp"
	case AgeClockDiffer:
		return "clock differs"
	}
	if a.Since < time.Minute {
		return "under 1m ago"
	}
	return durationText(a.Since) + " ago"
}

// durationText is the one duration format of this view: "12m", "5h07m", "3d".
func durationText(d time.Duration) string {
	switch {
	case d < time.Minute:
		return "under 1m"
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh%02dm", int(d.Hours()), int(d.Minutes())%60)
	default:
		return fmt.Sprintf("%dd", int(d.Hours()/24))
	}
}

// Stale reports whether the inventory age is known and older than StaleAfter.
// An absent, unreadable or clock-differing timestamp is not called stale: the
// kit cannot tell, and says so instead.
func (a Age) Stale() bool { return a.State == AgeKnown && a.Since > StaleAfter }

// InventoryAge is the age of the node's latest inventory push.
func InventoryAge(n cockpitapi.Node, now time.Time) Age { return AgeOf(n.InventoryReceivedAt, now) }

// DoctorAge is the age of the node's doctor summary.
func DoctorAge(n cockpitapi.Node, now time.Time) Age {
	if n.Doctor == nil {
		return Age{State: AgeAbsent}
	}
	return AgeOf(n.Doctor.GeneratedAt, now)
}

// doctorOld reports whether the doctor summary is stale by the inventory's own
// rule, or far enough behind the inventory that its age must be shown.
func doctorOld(n cockpitapi.Node, now time.Time) (stale, behind bool) {
	doc := DoctorAge(n, now)
	if doc.Stale() {
		return true, true
	}
	inv := InventoryAge(n, now)
	return false, doc.State == AgeKnown && inv.State == AgeKnown && doc.Since-inv.Since > cockpitapi.InventoryMaxPushInterval
}

// Warnings lists the conditions a caller should surface next to the payload:
// stale inventories and doctor summaries, timestamps this machine's clock
// cannot judge, and timestamps that are not timestamps.
func Warnings(nodes []cockpitapi.Node, now time.Time) []string {
	var out []string
	for _, n := range nodes {
		id := field(n.MachineID)
		for _, f := range []struct {
			what string
			age  Age
		}{
			{"last contact", AgeOf(n.LastSeen, now)},
			{"inventory", InventoryAge(n, now)},
			{"doctor summary", DoctorAge(n, now)},
		} {
			switch {
			case f.age.Stale() && f.what != "last contact": // last contact is liveness, never judged
				out = append(out, fmt.Sprintf("%s: %s is stale (%s %s, older than %s)", id, f.what, staleVerb(f.what), f.age.Text(), durationText(StaleAfter)))
			case f.age.State == AgeClockDiffer:
				out = append(out, fmt.Sprintf("%s: %s timestamp is ahead of this machine's clock (clock differs); staleness cannot be judged", id, f.what))
			case f.age.State == AgeUnreadable:
				out = append(out, fmt.Sprintf("%s: %s timestamp is not a valid RFC 3339 time", id, f.what))
			}
		}
	}
	return out
}

func staleVerb(what string) string {
	if what == "doctor summary" {
		return "ran"
	}
	return "received"
}

// field makes one server- or operator-supplied string safe for a table cell.
func field(s string) string {
	return redact.Terminal(s, redact.TerminalOptions{MaxRunes: MaxFieldRunes, Ellipsis: true})
}

// MaxFieldRunes caps a single-line field (a machine id, a label, a slug).
const MaxFieldRunes = 80

func displayLabel(n cockpitapi.Node) string {
	if strings.TrimSpace(n.Label) == "" {
		return NotReported
	}
	return field(n.Label)
}

func inventoryCell(n cockpitapi.Node, now time.Time) string {
	age := InventoryAge(n, now)
	if age.Stale() {
		return "STALE (" + age.Text() + ")"
	}
	return age.Text()
}

func doctorCounts(d *cockpitapi.DoctorSummary) string {
	if d == nil {
		return NotReported
	}
	c := d.Summary
	return fmt.Sprintf("%d pass, %d warn, %d fail, %d skip", c.Pass, c.Warn, c.Fail, c.Skip)
}

// doctorCell is the counts plus, whenever the summary is stale or well behind
// the inventory, its own age: counts alone read as current.
func doctorCell(n cockpitapi.Node, now time.Time) string {
	counts := doctorCounts(n.Doctor)
	if n.Doctor == nil {
		return counts
	}
	age := DoctorAge(n, now)
	stale, behind := doctorOld(n, now)
	switch {
	case stale:
		return counts + " (STALE: ran " + age.Text() + ")"
	case behind:
		return counts + " (ran " + age.Text() + ")"
	case age.State == AgeClockDiffer || age.State == AgeUnreadable || age.State == AgeAbsent:
		return counts + " (ran: " + age.Text() + ")"
	}
	return counts
}

// FormatList writes the machine table. "Last contact" is liveness only: the
// server's time of the machine's latest authenticated request of any kind.
func FormatList(w io.Writer, nodes []cockpitapi.Node, now time.Time) {
	if len(nodes) == 0 {
		fmt.Fprintln(w, "No machines have reported to this Cockpit.")
		return
	}
	fmt.Fprintf(w, "Machines on this Cockpit (%d). Last contact is liveness only, not health.\n", len(nodes))
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "MACHINE\tLABEL\tLAST CONTACT\tINVENTORY\tDOCTOR")
	for _, n := range nodes {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n",
			field(n.MachineID), displayLabel(n), AgeOf(n.LastSeen, now).Text(), inventoryCell(n, now), doctorCell(n, now))
	}
	_ = tw.Flush()
	fmt.Fprintln(w, "Run `opskit fleet nodes <machine_id>` for one machine's repos, overlays and doctor checks.")
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// FormatNode writes one machine in detail.
func FormatNode(w io.Writer, n cockpitapi.Node, now time.Time) {
	fmt.Fprintf(w, "Machine %s\n", field(n.MachineID))
	fmt.Fprintf(w, "  Label:         %s\n", displayLabel(n))
	fmt.Fprintf(w, "  Last contact:  %s (liveness only, not health)\n", AgeOf(n.LastSeen, now).Text())
	fmt.Fprintf(w, "  Inventory:     %s\n", inventoryCell(n, now))
	if n.Inventory == nil {
		fmt.Fprintf(w, "  Repos:         %s\n  Overlays:      %s\n", NotReported, NotReported)
	} else {
		inv := n.Inventory
		fmt.Fprintf(w, "  opskit:        %s %s/%s\n", orNotReported(inv.OpskitVersion), orNotReported(inv.OS), orNotReported(inv.Arch))
		fmt.Fprintf(w, "  Repos (%d):\n", len(inv.Repos))
		tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
		for _, r := range inv.Repos {
			fmt.Fprintf(tw, "    %s\tprojection: %s\texists: %s\n", field(r.Slug), orNotReported(r.Projection), yesNo(r.Exists))
		}
		_ = tw.Flush()
		fmt.Fprintf(w, "  Overlays (%d):\n", len(inv.Overlays))
		tw = tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
		for _, o := range inv.Overlays {
			fmt.Fprintf(tw, "    %s\tenabled: %s\texists: %s\n", field(o.Name), yesNo(o.Enabled), yesNo(o.Exists))
		}
		_ = tw.Flush()
	}
	if n.Doctor == nil {
		fmt.Fprintf(w, "  Doctor:        %s\n", NotReported)
	} else {
		docAge := DoctorAge(n, now)
		marker := ""
		if docAge.Stale() {
			marker = "STALE, "
		}
		fmt.Fprintf(w, "  Doctor:        %s (%sran %s)\n", doctorCounts(n.Doctor), marker, docAge.Text())
		tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
		for _, c := range n.Doctor.Checks {
			fmt.Fprintf(tw, "    %s\t%s\t%s\n", field(c.ID), field(c.Status), orNotReported(c.Mechanism))
		}
		_ = tw.Flush()
	}
	fmt.Fprintln(w, "For detail, run `opskit doctor --board` on that machine.")
}

func orNotReported(s string) string {
	if strings.TrimSpace(s) == "" {
		return NotReported
	}
	return field(s)
}
