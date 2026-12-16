// Package memory implements the shared curated-memory read operations: searching
// the local store with an opt-in Cockpit fleet arm, and reading one entry. Both
// the MCP tools (search_memory, get_memory_entry) and the `opskit memory` verbs
// call these handlers, so neither front end keeps its own copy of the logic.
package memory

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/redact"
	"github.com/hive-controls/ops-kit/internal/store"
)

// Search validation failures. Callers add their own prefix (a tool name or verb).
var (
	// ErrUnavailable: there is no local store and the fleet arm is not usable.
	ErrUnavailable = errors.New("memory store is unavailable")
	// ErrQueryRequired: the query is blank.
	ErrQueryRequired = errors.New("query is required")
	// ErrBadMaxChars: max_chars is below 1.
	ErrBadMaxChars = errors.New("max_chars must be a positive integer")
)

// SearchInput is one memory search. Fleet nil means "use the profile's
// fleet_search_default"; a non-nil value overrides it.
type SearchInput struct {
	Query    string
	Limit    int
	Fleet    *bool
	Thread   string
	Tag      string
	Project  string
	MaxChars *int
	// FleetTimeout bounds the Cockpit arm alone (the local search keeps the
	// caller's context). Zero leaves it to the caller's context, as the MCP tool
	// has always done.
	FleetTimeout time.Duration
}

// Row origins.
const (
	OriginLocal      = "local"
	OriginFleet      = "fleet"
	OriginLocalFleet = "local+fleet"
)

// Row is one merged search hit. Rank is the reciprocal-rank-fusion order key.
type Row struct {
	ID           string   `json:"id"`
	Project      string   `json:"project"`
	Kind         string   `json:"kind"`
	Score        float64  `json:"score"`
	Title        string   `json:"title,omitempty"`
	Summary      string   `json:"summary,omitempty"`
	Tags         []string `json:"tags,omitempty"`
	PromotedTo   string   `json:"promoted_to,omitempty"`
	HashMismatch bool     `json:"hash_mismatch,omitempty"`
	// Truncated: the server shortened this fleet hit's text to keep the answer
	// small; the whole entry is `memory show --fleet <id>`.
	Truncated    bool    `json:"truncated,omitempty"`
	Origin       string  `json:"origin"`
	MachineLabel string  `json:"machine_label,omitempty"`
	Rank         float64 `json:"-"`

	normTitle   string
	contentHash string
}

// SearchResult is the merged result of one Search.
type SearchResult struct {
	Query string `json:"query"`
	Rows  []Row  `json:"results"`
	// FleetSearched is true when the Cockpit arm ran and answered.
	FleetSearched bool `json:"fleet_searched"`
	// FleetRequested is true when the caller asked for (or the profile defaults
	// to) the fleet arm, whether or not a Cockpit is configured.
	FleetRequested bool `json:"fleet_requested"`
	// FleetNote is the note the arm leaves when it was skipped or failed, in the
	// form appended to the MCP text (a leading newline); Note is the same
	// without it.
	FleetNote string `json:"-"`
	Note      string `json:"note,omitempty"`
	// FleetHits are the fleet hits that survived the superseded filter, in
	// server order, for a caller that caches them to hydrate entries later.
	FleetHits []cockpitapi.FleetMemoryHit `json:"-"`

	maxChars *int
}

// noSummary is the text placeholder for a hit with no summary; JSON leaves the
// summary empty instead.
const noSummary = "(no summary)"

func nonEmptyOr(v, fallback string) string {
	if t := strings.TrimSpace(v); t != "" {
		return t
	}
	return fallback
}

func isCollectorMemoryAction(kind string) bool {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "memory-file", "memory-native-file", "memory_file", "memory_native_file", "memory-sync":
		return true
	default:
		return false
	}
}

func normMemKey(proj, title, summary string) string {
	base := strings.TrimSpace(title)
	if base == "" {
		base = strings.TrimSpace(summary)
	}
	if base == "" {
		return ""
	}
	return strings.ToLower(nonEmptyOr(proj, "global")) + "|" + strings.ToLower(strings.Join(strings.Fields(base), " "))
}

func clampOneLine(s string, max int) string {
	flat := strings.Join(strings.Fields(strings.TrimSpace(s)), " ")
	if flat == "" {
		return ""
	}
	if max > 0 && len(flat) > max {
		return strings.TrimSpace(flat[:max-3]) + "..."
	}
	return flat
}

// Search runs the local store search and, when the fleet arm is on, merges the
// Cockpit's hits into it by reciprocal-rank fusion. A fleet failure degrades to
// the local rows with a note rather than failing the search. mem and client may
// each be nil; the fleet arm needs a configured client.
func Search(ctx context.Context, mem *store.MemoryStore, client *cockpit.Client, in SearchInput) (SearchResult, error) {
	clientOK := client != nil && client.Configured()
	useFleet := clientOK && client.Config().FleetSearchDefault
	if in.Fleet != nil {
		useFleet = *in.Fleet
	}
	if mem == nil && !(useFleet && clientOK) {
		return SearchResult{}, ErrUnavailable
	}
	if strings.TrimSpace(in.Query) == "" {
		return SearchResult{}, ErrQueryRequired
	}
	if in.MaxChars != nil && *in.MaxChars < 1 {
		return SearchResult{}, ErrBadMaxChars
	}
	limit := in.Limit
	if limit <= 0 {
		limit = 10
	}
	var hits []store.EntryIndex
	if mem != nil {
		var err error
		hits, err = mem.Search(ctx, store.SearchFilter{
			Query:    in.Query,
			Project:  in.Project,
			ThreadID: in.Thread,
			Tag:      in.Tag,
			Limit:    limit,
		})
		if err != nil {
			return SearchResult{}, err
		}
	}

	res := SearchResult{Query: in.Query, FleetRequested: useFleet, maxChars: in.MaxChars}
	merged := make(map[string]Row, len(hits))
	hashToKey := make(map[string]string, len(hits))
	titleKeyToKey := make(map[string]string, len(hits))

	for i, h := range hits {
		proj := nonEmptyOr(h.Project, "global")
		rh := Row{
			ID:           h.ID,
			Project:      proj,
			Origin:       OriginLocal,
			Kind:         h.Kind,
			Score:        h.EffectiveScore,
			Title:        clampOneLine(h.Title, 120),
			Summary:      clampOneLine(h.Summary, 160),
			Tags:         h.Tags,
			PromotedTo:   h.PromotedTo,
			HashMismatch: h.Tampered,
			Rank:         1.0 / float64(60+i+1),
			normTitle:    normMemKey(proj, h.Title, h.Summary),
		}
		merged[h.ID] = rh
		if rh.normTitle != "" {
			titleKeyToKey[rh.normTitle] = h.ID
		}
	}

	if useFleet && clientOK {
		if in.Thread != "" || in.Tag != "" {
			// Local filters cannot be evaluated accurately on remote hits: fail closed on fleet-only hits.
			res.FleetNote = "\n(fleet-only hits suppressed because local thread/tag filter is active)"
		} else if fHits, err := searchFleet(ctx, client, in, limit); err != nil {
			if ra, busy := cockpit.IsBusy(err); busy {
				res.FleetNote = fmt.Sprintf("\n(fleet search unavailable; local results only: %s)", cockpit.BusyText(ra))
			} else {
				res.FleetNote = fmt.Sprintf("\n(fleet search unavailable; local results only: %s)", redact.OneLine(err.Error()))
			}
		} else {
			res.FleetSearched = true
			for j, fh := range fHits {
				if strings.TrimSpace(fh.SupersededBy) != "" {
					continue
				}
				res.FleetHits = append(res.FleetHits, fh)
				rrf := 1.0 / float64(60+j+1)
				fleetRepo := nonEmptyOr(fh.Repo, nonEmptyOr(fh.Project, "global"))
				fleetKind := nonEmptyOr(fh.Action, nonEmptyOr(fh.TopType, "fleet"))
				fleetTitle := clampOneLine(fh.Title, 120)
				fleetSummary := clampOneLine(nonEmptyOr(fh.Narrative, nonEmptyOr(fh.Body, fh.Summary)), 160)
				tKey := normMemKey(fleetRepo, fh.Title, fh.Summary)

				matchKey := ""
				if _, ok := merged[fh.ID]; ok {
					matchKey = fh.ID
				} else if fh.OriginID != "" {
					if _, ok := merged[fh.OriginID]; ok {
						matchKey = fh.OriginID
					}
				}
				if matchKey == "" && fh.ContentHash != "" {
					matchKey = hashToKey[strings.TrimSpace(fh.ContentHash)]
				}
				if matchKey == "" && tKey != "" {
					if prevKey, ok := titleKeyToKey[tKey]; ok {
						// Collapse duplicate collector hits (e.g., memory-file vs memory-native-file) or matching local entries.
						prev := merged[prevKey]
						if prev.Origin == OriginLocal || prev.Origin == OriginLocalFleet || isCollectorMemoryAction(prev.Kind) || isCollectorMemoryAction(fleetKind) {
							matchKey = prevKey
						}
					}
				}

				if matchKey != "" {
					cur := merged[matchKey]
					cur.Rank += rrf
					if cur.Origin == OriginLocal {
						cur.Origin = OriginLocalFleet
					}
					// A local row's text is the local entry's; only a fleet-only row
					// shows the server's shortened text.
					cur.Truncated = cur.Truncated || (cur.Origin == OriginFleet && fh.Truncated)
					if cur.MachineLabel == "" {
						cur.MachineLabel = nonEmptyOr(fh.MachineLabel, fh.MachineID)
					}
					// If both collector copies were fleet-only, prefer curated/richer non-empty text.
					if cur.Origin == OriginFleet && cur.Summary == "" && fleetSummary != "" {
						cur.Summary = fleetSummary
						cur.Kind = fleetKind
					}
					merged[matchKey] = cur
					continue
				}

				if fleetTitle == "" {
					fleetTitle = clampOneLine(fh.Summary, 120)
				}
				rh := Row{
					ID:           fh.ID,
					Project:      fleetRepo,
					Origin:       OriginFleet,
					MachineLabel: nonEmptyOr(fh.MachineLabel, fh.MachineID),
					Kind:         fleetKind,
					Score:        fh.Score,
					Title:        fleetTitle,
					Summary:      fleetSummary,
					Rank:         rrf,
					Truncated:    fh.Truncated,
					normTitle:    tKey,
					contentHash:  strings.TrimSpace(fh.ContentHash),
				}
				merged[fh.ID] = rh
				if rh.contentHash != "" {
					hashToKey[rh.contentHash] = fh.ID
				}
				if rh.normTitle != "" {
					titleKeyToKey[rh.normTitle] = fh.ID
				}
			}
		}
	}

	res.Note = strings.TrimSpace(res.FleetNote)
	ordered := make([]Row, 0, len(merged))
	for _, item := range merged {
		ordered = append(ordered, item)
	}
	sort.Slice(ordered, func(i, j int) bool {
		if ordered[i].Rank != ordered[j].Rank {
			return ordered[i].Rank > ordered[j].Rank
		}
		return ordered[i].ID < ordered[j].ID
	})
	if len(ordered) > limit {
		ordered = ordered[:limit]
	}
	res.Rows = ordered
	return res, nil
}

func searchFleet(ctx context.Context, client *cockpit.Client, in SearchInput, limit int) ([]cockpitapi.FleetMemoryHit, error) {
	if in.FleetTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, in.FleetTimeout)
		defer cancel()
	}
	return client.SearchFleetMemory(ctx, in.Query, in.Project, limit)
}

func (r Row) line(fullID bool) string {
	// Every field is one line, so none can start a row of its own.
	one := redact.OneLine
	shortID := one(r.ID)
	if !fullID && len(shortID) > 8 {
		shortID = shortID[:8]
	}
	var badge string
	switch r.Origin {
	case OriginLocalFleet:
		badge = " [local+fleet]"
	case OriginLocal:
		badge = " [local]"
	default:
		if r.MachineLabel != "" {
			badge = fmt.Sprintf(" [fleet@%s]", one(r.MachineLabel))
		} else {
			badge = " [fleet]"
		}
	}
	summary := one(nonEmptyOr(r.Summary, noSummary))
	title := one(r.Title)
	textPart := title
	if summary != "" && !strings.EqualFold(summary, title) {
		if textPart != "" {
			textPart += " — " + summary
		} else {
			textPart = summary
		}
	}
	var extra string
	if len(r.Tags) > 0 {
		tags := make([]string, len(r.Tags))
		for i, t := range r.Tags {
			tags[i] = one(t)
		}
		extra += " {" + strings.Join(tags, ",") + "}"
	}
	if r.PromotedTo != "" {
		extra += fmt.Sprintf(" [promoted -> %s]", one(r.PromotedTo))
	}
	if r.HashMismatch {
		extra += " [HASH-MISMATCH]"
	}
	if r.Truncated {
		extra += " [truncated: show the entry for the whole text]"
	}
	return fmt.Sprintf("- %s [%s/%s score=%.2f] %s%s%s", shortID, one(r.Kind), one(r.Project), r.Score, textPart, extra, badge)
}

// MCPHeader is the first line of the MCP tool's text.
const MCPHeader = "Memory search results (use get_memory_entry(id) for full body):"

// TextOptions tunes FormatWith. The zero value is the MCP form.
type TextOptions struct {
	// Header replaces the first line of a non-empty result.
	Header string
	// FullIDs shows whole ids instead of their first eight characters.
	FullIDs bool
}

// FormatText renders the result in the compact form the MCP tool returns,
// clamped at a row boundary to the input's MaxChars.
func (r SearchResult) FormatText() string { return r.FormatWith(TextOptions{}) }

// FormatWith is FormatText with the CLI's header and full ids.
func (r SearchResult) FormatWith(o TextOptions) string {
	if len(r.Rows) == 0 {
		return "No memory entries matched." + r.FleetNote
	}
	header := o.Header
	if header == "" {
		header = MCPHeader
	}
	var sb strings.Builder
	sb.WriteString(header + "\n")
	truncated := false
	included := 0
	maxChars := 0
	if r.maxChars != nil {
		maxChars = *r.maxChars
	}
	truncFooter := "\n... (truncated at max_chars row boundary)"
	for _, item := range r.Rows {
		candidate := item.line(o.FullIDs) + "\n"
		if maxChars > 0 && sb.Len()+len(candidate)+len(truncFooter) > maxChars {
			truncated = true
			break
		}
		sb.WriteString(candidate)
		included++
	}
	if truncated {
		sb.WriteString(fmt.Sprintf("... (truncated: showed %d of %d rows within max_chars=%d)", included, len(r.Rows), maxChars))
	}
	if r.FleetNote != "" && (maxChars == 0 || sb.Len()+len(r.FleetNote) <= maxChars) {
		sb.WriteString(r.FleetNote)
	}
	return strings.TrimRight(sb.String(), "\n")
}
