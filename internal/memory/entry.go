package memory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/redact"
	"github.com/hive-controls/ops-kit/internal/store"
)

// ErrFleetIncomplete wraps the failure to fetch an entry whose cached search hit
// the server shortened: the shortened hit is never presented as the entry, and
// the failure is never read as "no such entry".
var ErrFleetIncomplete = errors.New("the cached fleet hit is truncated and the full entry could not be fetched")

// ErrStoreUnavailable: the local store is unavailable and no fleet entry matched.
var ErrStoreUnavailable = errors.New("memory store unavailable")

// Entry sources.
const (
	SourceLocal = "local"
	SourceFleet = "fleet"
)

// EntryView is one memory entry as shown to a person or an agent, whichever
// store it came from.
type EntryView struct {
	ID         string   `json:"id"`
	OriginID   string   `json:"origin_id,omitempty"`
	Title      string   `json:"title"`
	Kind       string   `json:"kind"`
	Scope      string   `json:"scope"`
	Project    string   `json:"project"`
	Runtime    string   `json:"runtime"`
	Origin     string   `json:"origin,omitempty"`
	ThreadID   string   `json:"thread_id,omitempty"`
	PromotedTo string   `json:"promoted_to,omitempty"`
	PromotedAt string   `json:"promoted_at,omitempty"`
	Tags       []string `json:"tags,omitempty"`
	Tampered   bool     `json:"tampered,omitempty"`
	Summary    string   `json:"summary,omitempty"`
	Body       string   `json:"body"`

	// What a fleet entry carries beyond a local one (cockpitapi.MemoryEntry). A
	// local entry leaves them empty, and a fleet entry leaves Scope and Runtime
	// empty: the Cockpit does not say them, so they are not invented.
	Repo         string `json:"repo,omitempty"`
	TopType      string `json:"top_type,omitempty"`
	Action       string `json:"action,omitempty"`
	CreatedAt    string `json:"created_at,omitempty"`
	Narrative    string `json:"narrative,omitempty"`
	SupersededBy string `json:"superseded_by,omitempty"`
	ContentHash  string `json:"content_hash,omitempty"`

	// fleet marks a view built from a Cockpit entry; rawSummary is that entry's
	// summary as stored. Both exist only so MarshalJSON can keep the values the
	// legacy keys carried.
	fleet      bool
	rawSummary string
}

// MarshalJSON keeps the --json shape a script may rely on: this change only adds
// keys. The text renderer shows a fleet entry without the scope and runtime the
// Cockpit never said, but the legacy keys of the JSON keep the values they have
// always carried for a fleet entry (kind from the action or top type, scope and
// runtime "fleet", project from the repo, body falling back to the narrative and
// the summary). Removing those invented values is a decision for the operator, not
// a side effect of a rendering change; the pushed subtype is the new key "subtype".
func (v EntryView) MarshalJSON() ([]byte, error) {
	type plain EntryView // no methods: the default encoding
	if !v.fleet {
		return json.Marshal(plain(v))
	}
	body := nonEmptyOr(v.Body, nonEmptyOr(v.Narrative, v.rawSummary))
	summary := v.Summary
	if summary == "" && strings.TrimSpace(v.Body) != "" {
		summary = strings.TrimSpace(v.Narrative)
	}
	if summary == body || summary == v.Title {
		summary = ""
	}
	out := struct {
		plain
		Subtype string `json:"subtype,omitempty"`
	}{plain: plain(v), Subtype: v.Kind}
	out.plain.Kind = nonEmptyOr(v.Action, nonEmptyOr(v.TopType, "fleet"))
	out.plain.Scope, out.plain.Runtime = "fleet", "fleet"
	out.plain.Project = nonEmptyOr(v.Repo, nonEmptyOr(v.Project, "global"))
	out.plain.Summary, out.plain.Body = summary, body
	return json.Marshal(out)
}

// ShowResult is the outcome of Show. FleetRecord is the Cockpit's own record
// (cockpitapi.MemoryEntry) when the entry came from the fleet, so a caller that
// wants the contract shape does not have to rebuild it from the view.
type ShowResult struct {
	Source      string                  `json:"source"`
	Entry       EntryView               `json:"entry"`
	FleetRecord *cockpitapi.MemoryEntry `json:"fleet_record,omitempty"`
}

// FormatText renders the entry in the form shared by the MCP tool and the CLI.
func (r ShowResult) FormatText() string { return FormatEntry(r.Entry) }

// FleetEntryFunc resolves one fleet entry by id or unique prefix. It returns an
// error wrapping store.ErrNotFound for an unknown id and store.ErrAmbiguousPrefix
// for an ambiguous prefix. The MCP server resolves from its session cache of
// search hits (no network); the CLI reads GET /v1/memory/{id}.
type FleetEntryFunc func(ctx context.Context, idOrPrefix string) (cockpitapi.MemoryEntry, error)

// FleetSource reads entries from the Cockpit's GET /v1/memory/{id}, gated by
// cockpit.Gate: a Cockpit known not to advertise capability memory (or a legacy
// or incompatible one) fails fast with a *cockpit.NotServedError from the cached
// handshake alone; otherwise the call goes out under the client's read deadline
// and a 404 is "no such entry" or "not served" as the gate decides (probe lets
// it make one handshake call to tell them apart when the cache cannot). The
// route takes an exact id, not a prefix.
func FleetSource(client *cockpit.Client, dataDir string, probe bool) FleetEntryFunc {
	return func(ctx context.Context, id string) (cockpitapi.MemoryEntry, error) {
		g, err := cockpit.NewGate(ctx, client, dataDir, cockpitapi.CapabilityMemory, probe)
		if err != nil {
			return cockpitapi.MemoryEntry{}, err
		}
		rec, err := client.GetMemoryEntry(ctx, id)
		if err != nil {
			return cockpitapi.MemoryEntry{}, g.Interpret(ctx, err, id)
		}
		return rec, nil
	}
}

// ShowInput selects what Show reads. With FleetOnly the local store is not
// consulted and Fleet must be set; otherwise the local store is read first and
// Fleet, when set, is the fallback for an id the local store does not have.
type ShowInput struct {
	ID        string
	Memory    *store.MemoryStore
	Fleet     FleetEntryFunc
	FleetOnly bool
}

// Show reads one entry. Errors carry no tool or verb prefix.
func Show(ctx context.Context, in ShowInput) (ShowResult, error) {
	if err := formats.SafeID(in.ID); err != nil {
		return ShowResult{}, err
	}
	if in.FleetOnly {
		if in.Fleet == nil {
			return ShowResult{}, cockpit.ErrUnconfigured
		}
		rec, err := in.Fleet(ctx, in.ID)
		if err != nil {
			return ShowResult{}, err
		}
		return fleetResult(rec), nil
	}
	var localErr error
	if in.Memory != nil {
		e, err := in.Memory.GetEntry(ctx, in.ID)
		if err == nil {
			return ShowResult{Source: SourceLocal, Entry: localEntryView(e)}, nil
		}
		if !errors.Is(err, store.ErrNotFound) {
			return ShowResult{}, err
		}
		localErr = err
	}
	if in.Fleet != nil {
		if rec, ferr := in.Fleet(ctx, in.ID); ferr == nil {
			return fleetResult(rec), nil
		} else if _, busy := cockpit.IsBusy(ferr); busy || errors.Is(ferr, store.ErrAmbiguousPrefix) || errors.Is(ferr, ErrFleetIncomplete) {
			// A busy Cockpit is not "no such entry".
			return ShowResult{}, ferr
		}
	}
	if in.Memory == nil {
		return ShowResult{}, ErrStoreUnavailable
	}
	return ShowResult{}, localErr
}

func fleetResult(rec cockpitapi.MemoryEntry) ShowResult {
	return ShowResult{Source: SourceFleet, Entry: fleetEntryView(rec), FleetRecord: &rec}
}

// EntryFromHit drops a search hit's score to give the entry shape the Cockpit
// serves at GET /v1/memory/{id}.
func EntryFromHit(h cockpitapi.FleetMemoryHit) cockpitapi.MemoryEntry {
	return cockpitapi.MemoryEntry{
		ID:           h.ID,
		OriginID:     h.OriginID,
		ContentHash:  h.ContentHash,
		Title:        h.Title,
		Repo:         h.Repo,
		Project:      h.Project,
		Summary:      h.Summary,
		Narrative:    h.Narrative,
		Body:         h.Body,
		TopType:      h.TopType,
		Action:       h.Action,
		MachineID:    h.MachineID,
		MachineLabel: h.MachineLabel,
		SupersededBy: h.SupersededBy,
		CreatedAt:    h.CreatedAt,
		Kind:         h.Kind,
		Tags:         h.Tags,
	}
}

// FormatEntry renders an entry view.
func FormatEntry(v EntryView) string {
	var sb strings.Builder
	// Every header is one line, so none can start a line of its own; only the body spans lines.
	one := redact.OneLine
	if v.Origin != "" {
		fmt.Fprintf(&sb, "ID: %s %s\n", one(v.ID), one(v.Origin))
	} else {
		fmt.Fprintf(&sb, "ID: %s\n", one(v.ID))
	}
	if v.OriginID != "" && v.OriginID != v.ID {
		fmt.Fprintf(&sb, "Origin-ID: %s\n", one(v.OriginID))
	}
	if v.ContentHash != "" {
		fmt.Fprintf(&sb, "Content-Hash: %s\n", one(v.ContentHash))
	}
	fmt.Fprintf(&sb, "Title: %s\n", one(v.Title))
	// A local entry always has all four of kind, scope, project and runtime; a
	// fleet entry has what the Cockpit stored, and a part it does not carry is
	// left out rather than filled in.
	local := v.Scope != ""
	var meta []string
	add := func(label, val string, always bool) {
		if val != "" || always {
			meta = append(meta, label+": "+one(val))
		}
	}
	add("Kind", v.Kind, local)
	add("Scope", v.Scope, false)
	add("Repo", v.Repo, false)
	project := v.Project
	if local && project == "" {
		project = "global"
	}
	add("Project", project, false)
	add("Runtime", v.Runtime, local)
	add("Top type", v.TopType, false)
	add("Action", v.Action, false)
	if len(meta) > 0 {
		sb.WriteString(strings.Join(meta, " | ") + "\n")
	}
	if v.CreatedAt != "" {
		fmt.Fprintf(&sb, "Created: %s\n", one(v.CreatedAt))
	}
	if v.SupersededBy != "" {
		fmt.Fprintf(&sb, "Superseded by: %s\n", one(v.SupersededBy))
	}
	if v.ThreadID != "" {
		fmt.Fprintf(&sb, "Thread: %s\n", one(v.ThreadID))
	}
	if v.PromotedTo != "" {
		fmt.Fprintf(&sb, "Promoted: %s (%s)\n", one(v.PromotedTo), one(v.PromotedAt))
	}
	if len(v.Tags) > 0 {
		tags := make([]string, len(v.Tags))
		for i, t := range v.Tags {
			tags[i] = one(t)
		}
		fmt.Fprintf(&sb, "Tags: %s\n", strings.Join(tags, ", "))
	}
	if v.Tampered {
		sb.WriteString("WARNING: content_hash mismatch detected (possible tampering).\n")
	}
	if v.Summary != "" {
		fmt.Fprintf(&sb, "Summary: %s\n", one(v.Summary))
	}
	narrative := strings.TrimSpace(v.Narrative)
	if narrative != "" {
		fmt.Fprintf(&sb, "\nNarrative:\n%s\n", narrative)
	}
	if v.Body != "" || narrative == "" {
		fmt.Fprintf(&sb, "\n%s", v.Body)
	}
	return sb.String()
}

func localEntryView(e store.Entry) EntryView {
	return EntryView{
		ID:         e.ID,
		Title:      e.Title,
		Kind:       e.Kind,
		Scope:      e.Scope,
		Project:    nonEmptyOr(e.Project, "global"),
		Runtime:    e.Runtime,
		ThreadID:   e.ThreadID,
		PromotedTo: e.PromotedTo,
		PromotedAt: e.PromotedAt,
		Tags:       e.Tags,
		Tampered:   e.Tampered,
		Summary:    e.Summary,
		Body:       e.Body,
	}
}

func fleetEntryView(fh cockpitapi.MemoryEntry) EntryView {
	machine := nonEmptyOr(fh.MachineLabel, fh.MachineID)
	origin := "[fleet]"
	if machine != "" {
		origin = fmt.Sprintf("[fleet@%s]", machine)
	}
	// What the entry carries and nothing else: the title the Cockpit stored (a
	// first line of the summary only when it stored none), then summary, narrative
	// and body as the web view shows them.
	title := nonEmptyOr(fh.Title, strings.Join(strings.Fields(strings.TrimSpace(fh.Summary)), " "))
	return EntryView{
		ID:           nonEmptyOr(fh.ID, fh.OriginID),
		OriginID:     strings.TrimSpace(fh.OriginID),
		Title:        title,
		Kind:         fh.Kind,
		Project:      fh.Project,
		Repo:         fh.Repo,
		TopType:      fh.TopType,
		Action:       fh.Action,
		CreatedAt:    fh.CreatedAt,
		Origin:       origin,
		Tags:         fh.Tags,
		Summary:      strings.TrimSpace(fh.Summary),
		Narrative:    fh.Narrative,
		Body:         fh.Body,
		SupersededBy: fh.SupersededBy,
		ContentHash:  fh.ContentHash,
		fleet:        true,
		rawSummary:   fh.Summary,
	}
}
