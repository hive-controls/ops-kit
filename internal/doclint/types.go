// Package doclint implements the pure-Go opskit docs knowledge kernel:
// frontmatter contract validation, repo-wide slug uniqueness, [[wikilink]] checking
// with ratchet baseline, idempotent llms.txt generation, directory scaffolding,
// and catchup auditing.
package doclint

// Frontmatter represents the YAML frontmatter contract on repository docs.
type Frontmatter struct {
	Name         string   `json:"name,omitempty" yaml:"name,omitempty"`
	Title        string   `json:"title,omitempty" yaml:"title,omitempty"`
	Purpose      string   `json:"purpose,omitempty" yaml:"purpose,omitempty"`
	Status       string   `json:"status,omitempty" yaml:"status,omitempty"`
	Canonical    *bool    `json:"canonical,omitempty" yaml:"canonical,omitempty"`
	Kind         string   `json:"kind,omitempty" yaml:"kind,omitempty"`
	Scope        string   `json:"scope,omitempty" yaml:"scope,omitempty"`
	Archetype    string   `json:"archetype,omitempty" yaml:"archetype,omitempty"`
	Supersedes   string   `json:"supersedes,omitempty" yaml:"supersedes,omitempty"`
	SupersededBy string   `json:"superseded_by,omitempty" yaml:"superseded_by,omitempty"`
	Tags         []string `json:"tags,omitempty" yaml:"tags,omitempty"`
}

// IsCanonical reports whether frontmatter marks the doc as canonical.
func (f Frontmatter) IsCanonical() bool {
	if f.Canonical != nil && *f.Canonical {
		return true
	}
	return f.Status == "canonical" || f.Status == "Canonical" || f.Status == "CANONICAL"
}

// WikilinkRef records one [[target]] citation parsed from a markdown document.
type WikilinkRef struct {
	File    string `json:"file"`
	Line    int    `json:"line"`
	Raw     string `json:"raw"`
	Target  string `json:"target"`
	Context string `json:"context,omitempty"` // "prose" or "refs"
}

// MarkdownLinkRef records one local markdown link `](target.md)` parsed from a document.
type MarkdownLinkRef struct {
	File    string `json:"file"`
	Line    int    `json:"line"`
	Raw     string `json:"raw"`
	Target  string `json:"target"`
	Context string `json:"context,omitempty"` // "prose" or "refs"
}

// DocInfo captures parsed frontmatter, wikilinks, and local markdown links for one scanned file.
type DocInfo struct {
	RelPath        string            `json:"rel_path"`
	AbsPath        string            `json:"-"`
	HeadingTitle   string            `json:"heading_title,omitempty"`
	HasFrontmatter bool              `json:"has_frontmatter"`
	Frontmatter    Frontmatter       `json:"frontmatter,omitempty"`
	ParseError     string            `json:"parse_error,omitempty"`
	ContractErrors []string          `json:"contract_errors,omitempty"`
	Wikilinks      []WikilinkRef     `json:"wikilinks,omitempty"`
	MarkdownLinks  []MarkdownLinkRef `json:"markdown_links,omitempty"`
}

// LintOptions configures repository documentation linting.
type LintOptions struct {
	Roots              []string
	BaselineFile       string
	Strict             bool
	RequireFrontmatter bool
	UpdateBaseline     bool
}

// LintReport summarizes doc contract, slug uniqueness, and [[wikilink]] checks.
type LintReport struct {
	RepoRoot           string        `json:"repo_root"`
	Roots              []string      `json:"roots"`
	ScannedFiles       int           `json:"scanned_files"`
	TrackedDocs        int           `json:"tracked_docs"`
	CanonicalDocs      int           `json:"canonical_docs"`
	MissingFrontmatter []string      `json:"missing_frontmatter,omitempty"`
	ContractErrors     []string      `json:"contract_errors,omitempty"`
	DuplicateNames     []string      `json:"duplicate_names,omitempty"`
	DeadLinks          []WikilinkRef `json:"dead_links,omitempty"`
	Baseline           *int          `json:"baseline,omitempty"`
	BaselineUpdated    bool          `json:"baseline_updated,omitempty"`
	Passed             bool          `json:"passed"`
}

// LLMsOptions configures llms.txt generation and freshness checking.
type LLMsOptions struct {
	Roots      []string
	OutputPath string
	Check      bool
	AllowEmpty bool
}

// LLMsResult summarizes generated or checked llms.txt state.
type LLMsResult struct {
	OutputPath     string `json:"output_path"`
	CanonicalCount int    `json:"canonical_count"`
	Changed        bool   `json:"changed"`
	Written        bool   `json:"written"`
}

// ScaffoldOptions configures standard or minimal docs layout initialization.
type ScaffoldOptions struct {
	Layout string
	DryRun bool
}

// ScaffoldResult reports files created or skipped during scaffold.
type ScaffoldResult struct {
	Layout  string   `json:"layout"`
	DryRun  bool     `json:"dry_run"`
	Created []string `json:"created,omitempty"`
	Skipped []string `json:"skipped,omitempty"`
}

// CatchupCandidate describes a doc missing or carrying incomplete frontmatter.
type CatchupCandidate struct {
	RelPath        string   `json:"rel_path"`
	Status         string   `json:"status"` // "missing_frontmatter" or "incomplete_frontmatter"
	SuggestedName  string   `json:"suggested_name,omitempty"`
	SuggestedTitle string   `json:"suggested_title,omitempty"`
	Issues         []string `json:"issues,omitempty"`
}

// CatchupReport summarizes a read-only audit for bringing a repository's docs into conformance.
type CatchupReport struct {
	RepoRoot              string             `json:"repo_root"`
	Roots                 []string           `json:"roots"`
	ScannedFiles          int                `json:"scanned_files"`
	MissingFrontmatter    []CatchupCandidate `json:"missing_frontmatter,omitempty"`
	IncompleteFrontmatter []CatchupCandidate `json:"incomplete_frontmatter,omitempty"`
	DeadLinks             []WikilinkRef      `json:"dead_links,omitempty"`
	OrphanDocs            []string           `json:"orphan_docs,omitempty"`
	CanonicalCount        int                `json:"canonical_count"`
	LLMsTxtStatus         string             `json:"llms_txt_status"` // "current", "stale", or "missing"
}

// GraphNode represents one slugged document node in the derived doc-link graph.
type GraphNode struct {
	Slug      string `json:"slug"`
	RelPath   string `json:"rel_path"`
	Canonical bool   `json:"canonical"`
	Scope     string `json:"scope,omitempty"`
	Status    string `json:"status,omitempty"`
	Archetype string `json:"archetype,omitempty"`
}

// GraphEdge represents one deduplicated directed citation or supersession edge.
type GraphEdge struct {
	Source   string `json:"source"`
	Target   string `json:"target"`
	Kind     string `json:"kind"`    // "wikilink", "mdlink", "supersedes", "superseded_by"
	Context  string `json:"context"` // "prose", "refs", "fm"
	Line     int    `json:"line"`
	Resolved bool   `json:"resolved"`
}

// GraphOptions configures derived doc-link graph construction.
type GraphOptions struct {
	Roots  []string
	OutDir string
	Write  bool
}

// GraphReport summarizes the derived doc-link graph.
type GraphReport struct {
	RepoRoot          string      `json:"repo_root"`
	Roots             []string    `json:"roots"`
	Nodes             []GraphNode `json:"nodes"`
	Edges             []GraphEdge `json:"edges"`
	WikilinkCount     int         `json:"wikilink_count"`
	MDLinkCount       int         `json:"mdlink_count"`
	SupersessionCount int         `json:"supersession_count"`
	DeadEdges         int         `json:"dead_edges"`
	SkippedMDTargets  int         `json:"skipped_md_targets"`
	Written           bool        `json:"written,omitempty"`
	OutDir            string      `json:"out_dir,omitempty"`
}

// ScoreEntry holds one ranked node's deterministic PageRank link-value score.
type ScoreEntry struct {
	Slug            string  `json:"slug"`
	Prior           float64 `json:"prior"`
	Score           float64 `json:"score"`
	InboundWeighted float64 `json:"inbound_weighted"`
	Rank            int     `json:"rank"`
}

// ScoreOptions configures doc-link PageRank scoring.
type ScoreOptions struct {
	Roots  []string
	OutDir string
	Write  bool
}

// ScoreReport summarizes deterministic link-value scoring across the doc-link graph.
type ScoreReport struct {
	RepoRoot    string       `json:"repo_root"`
	Roots       []string     `json:"roots"`
	NodesScored int          `json:"nodes_scored"`
	TopSlug     string       `json:"top_slug,omitempty"`
	TopScore    float64      `json:"top_score,omitempty"`
	Entries     []ScoreEntry `json:"entries"`
	Written     bool         `json:"written,omitempty"`
	OutDir      string       `json:"out_dir,omitempty"`
}
