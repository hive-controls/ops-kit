package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/content"
	"github.com/hive-controls/ops-kit/internal/budget"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/daemon"
	"github.com/hive-controls/ops-kit/internal/denylist"
	"github.com/hive-controls/ops-kit/internal/doctor"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/gitgate"
	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/mcp"
	"github.com/hive-controls/ops-kit/internal/overlay"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/repos"
	"github.com/hive-controls/ops-kit/internal/secrets"
	"github.com/hive-controls/ops-kit/internal/store"
	"github.com/hive-controls/ops-kit/internal/syncer"
	"github.com/hive-controls/ops-kit/schema"
)

func runDoctor(args []string, stdout, stderr io.Writer) (code int) {
	env, stderr := beginEnvelope(args, kindDoctorReport, stdout, stderr)
	defer env.finish(&code)
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "output JSON report")
	boardOut := fs.Bool("board", false, "output computed mechanism status board")
	ciMode := fs.Bool("ci", false, "fail closed on any skipped or failed check")
	verbose := fs.Bool("verbose", false, "show all structured findings in text output")
	repoRootFlag := fs.String("repo", "", "repository root to scan (defaults to detected repo root)")
	if err := fs.Parse(args); err != nil {
		return env.usage(err)
	}
	env.bind(*jsonOut)

	root := strings.TrimSpace(*repoRootFlag)
	hasRepo := root != ""
	if !hasRepo {
		wd, err := os.Getwd()
		if err != nil {
			fmt.Fprintf(stderr, "opskit doctor: %v\n", err)
			return 1
		}
		root, hasRepo = findRepoRoot(wd)
	}

	resolver := paths.Default()
	homeDir, err := resolver.Home()
	if err != nil {
		fmt.Fprintf(stderr, "opskit doctor: %v\n", err)
		return 1
	}
	runner := buildDoctorRunner(root, hasRepo, homeDir, resolver, loadSecretRegistry(resolver, ""))
	rep := runner.RunAll(context.Background())

	if *boardOut {
		board := doctor.BuildBoard(rep)
		if *jsonOut {
			env.payload(kindDoctorBoard, board)
		} else {
			if err := doctor.RenderBoardText(stdout, board); err != nil {
				fmt.Fprintf(stderr, "opskit doctor: %v\n", err)
				return 1
			}
		}
		return doctorExit(env, rep, *ciMode)
	}

	if *jsonOut {
		env.payload(kindDoctorReport, rep)
	} else {
		if err := doctor.RenderTextWithOptions(stdout, rep, doctor.RenderTextOptions{Verbose: *verbose}); err != nil {
			fmt.Fprintf(stderr, "opskit doctor: %v\n", err)
			return 1
		}
	}
	return doctorExit(env, rep, *ciMode)
}

// doctorExit maps a report to the exit code and, on failure, to the envelope
// error (the report itself stays in data).
func doctorExit(env *envelopeRun, rep doctor.Report, ci bool) int {
	exit := doctor.ExitCode(rep, ci)
	if exit == 0 {
		return 0
	}
	return env.fail(exit, errCodeDoctorFailed,
		fmt.Sprintf("doctor: %d fail, %d skip, %d warn", rep.Summary.Fail, rep.Summary.Skip, rep.Summary.Warn),
		"see data.checks for the failing checks")
}

// maxGoneFilesListed bounds details.gone_files of the denylist.repo check.
const maxGoneFilesListed = 20

func buildDoctorRunner(repoRoot string, hasRepo bool, homeDir string, resolver paths.Resolver, secReg *secrets.Registry) *doctor.Runner {
	adapters := defaultAdapters()
	engine := syncer.NewEngine(adapters, resolver, syncer.NewFileLedgerStore())

	syncOpts := syncer.Options{
		RepoRoot:    repoRoot,
		HomeDir:     homeDir,
		MachineOnly: !hasRepo,
	}
	target := harness.Target{
		RepoRoot: repoRoot,
		HomeDir:  homeDir,
		Paths:    resolver,
	}

	runner := doctor.NewRunner(
		doctor.CheckFunc{
			CheckID: "budget.rules",
			Fn: func(_ context.Context) doctor.CheckResult {
				rules, err := content.LoadRules()
				if err != nil {
					return doctor.CheckResult{Name: "Core Rule Budget", Status: doctor.StatusFail, Mechanism: doctor.MechPresentInert, Message: err.Error()}
				}
				items := make([]budget.Item, 0, len(rules))
				for _, r := range rules {
					items = append(items, budget.Item{Name: r.Name, Text: r.Content})
				}
				rep, err := budget.CheckRules(items)
				if err != nil {
					return doctor.CheckResult{Name: "Core Rule Budget", Status: doctor.StatusFail, Mechanism: doctor.MechPresentInert, Message: err.Error()}
				}
				return doctor.CheckResult{
					Name:      "Core Rule Budget",
					Status:    doctor.StatusPass,
					Mechanism: doctor.MechLive,
					Message:   fmt.Sprintf("%d core rule(s), %d est. tokens / %d bytes (cap %d / %d)", rep.ItemCount, rep.EstimatedTokens, rep.TotalBytes, budget.MaxCoreRuleTokens, budget.MaxCoreRuleBytes),
				}
			},
		},
		doctor.CheckFunc{
			CheckID: "budget.skills",
			Fn: func(_ context.Context) doctor.CheckResult {
				skills, err := content.LoadSkills()
				if err != nil {
					return doctor.CheckResult{Name: "Core Skill Metadata Budget", Status: doctor.StatusFail, Mechanism: doctor.MechPresentInert, Message: err.Error()}
				}
				items := make([]budget.Item, 0, len(skills))
				for _, s := range skills {
					items = append(items, budget.Item{Name: s.Name, Text: s.Metadata})
				}
				rep, err := budget.CheckSkillMetadata(items)
				if err != nil {
					return doctor.CheckResult{Name: "Core Skill Metadata Budget", Status: doctor.StatusFail, Mechanism: doctor.MechPresentInert, Message: err.Error()}
				}
				return doctor.CheckResult{
					Name:      "Core Skill Metadata Budget",
					Status:    doctor.StatusPass,
					Mechanism: doctor.MechLive,
					Message:   fmt.Sprintf("%d skill(s), %d est. tokens / %d bytes (cap %d / %d)", rep.ItemCount, rep.EstimatedTokens, rep.TotalBytes, budget.MaxCoreSkillMetaTokens, budget.MaxCoreSkillMetaBytes),
				}
			},
		},
		doctor.CheckFunc{
			CheckID: "budget.packs",
			Fn: func(ctx context.Context) doctor.CheckResult {
				var profileCfg formats.ProfileConfig
				if pPath, err := resolver.ProfilePath(); err != nil {
					return doctor.CheckResult{Name: "Opt-in Packs & External Skills Footprint", Status: doctor.StatusFail, Mechanism: doctor.MechPresentInert, Message: err.Error()}
				} else if raw, rerr := os.ReadFile(pPath); rerr == nil {
					parsed, perr := formats.LoadProfileYAML(raw)
					if perr != nil {
						return doctor.CheckResult{Name: "Opt-in Packs & External Skills Footprint", Status: doctor.StatusFail, Mechanism: doctor.MechPresentInert, Message: fmt.Sprintf("parse profile.yaml: %v", perr)}
					}
					profileCfg = parsed
				} else if !os.IsNotExist(rerr) {
					return doctor.CheckResult{Name: "Opt-in Packs & External Skills Footprint", Status: doctor.StatusFail, Mechanism: doctor.MechPresentInert, Message: rerr.Error()}
				}
				var opskitCfg formats.OpskitConfig
				if hasRepo {
					if raw, rerr := os.ReadFile(filepath.Join(repoRoot, ".opskit.yaml")); rerr == nil {
						parsed, perr := formats.LoadOpskitYAML(raw)
						if perr != nil {
							return doctor.CheckResult{Name: "Opt-in Packs & External Skills Footprint", Status: doctor.StatusFail, Mechanism: doctor.MechPresentInert, Message: fmt.Sprintf("parse .opskit.yaml: %v", perr)}
						}
						opskitCfg = parsed
					} else if !os.IsNotExist(rerr) {
						return doctor.CheckResult{Name: "Opt-in Packs & External Skills Footprint", Status: doctor.StatusFail, Mechanism: doctor.MechPresentInert, Message: rerr.Error()}
					}
				}
				var overlayRules []content.Rule
				var overlayAgents []content.Agent
				ovs, oerr := overlay.ResolveOverlays(resolver, profileCfg)
				if oerr != nil {
					return doctor.CheckResult{Name: "Opt-in Packs & External Skills Footprint", Status: doctor.StatusWarn, Mechanism: doctor.MechArmed, Message: oerr.Error()}
				}
				overlayAgents, oerr = overlay.LoadAgents(ovs)
				if oerr != nil {
					return doctor.CheckResult{Name: "Opt-in Packs & External Skills Footprint", Status: doctor.StatusWarn, Mechanism: doctor.MechArmed, Message: oerr.Error()}
				}
				if hasRepo {
					overlayRules, oerr = overlay.LoadRules(ovs)
					if oerr != nil {
						return doctor.CheckResult{Name: "Opt-in Packs & External Skills Footprint", Status: doctor.StatusWarn, Mechanism: doctor.MechArmed, Message: oerr.Error()}
					}
					slug, serr := repos.ResolveProjectSlug(ctx, repoRoot, "")
					if serr != nil {
						return doctor.CheckResult{Name: "Opt-in Packs & External Skills Footprint", Status: doctor.StatusWarn, Mechanism: doctor.MechArmed, Message: "repository overlay not evaluated: " + serr.Error()}
					}
					if slug != "" {
						ovRepo, oerr := overlay.LoadRepoOverride(ovs, slug)
						if oerr != nil {
							return doctor.CheckResult{Name: "Opt-in Packs & External Skills Footprint", Status: doctor.StatusWarn, Mechanism: doctor.MechArmed, Message: oerr.Error()}
						}
						if ovRepo.Config != nil {
							opskitCfg = overlay.MergeRepoOverrideIntoOpskit(opskitCfg, *ovRepo.Config)
						}
						overlayRules = append(overlayRules, ovRepo.Rules...)
						overlayAgents = append(overlayAgents, ovRepo.Agents...)
					}
				}
				extras, err := syncer.ResolveConfiguredExtras(resolver, profileCfg, opskitCfg, hasRepo, nil, nil)
				if err != nil {
					return doctor.CheckResult{
						Name:      "Opt-in Packs & External Skills Footprint",
						Status:    doctor.StatusWarn,
						Mechanism: doctor.MechArmed,
						Message:   err.Error(),
					}
				}
				var localRules []harness.RuleDoc
				var localAgents []harness.AgentDoc
				if hasRepo {
					localRules, err = syncer.LoadLocalRules(filepath.Join(repoRoot, ".opskit", "local-rules"))
					if err != nil {
						return doctor.CheckResult{Name: "Opt-in Packs & External Skills Footprint", Status: doctor.StatusWarn, Mechanism: doctor.MechArmed, Message: err.Error()}
					}
					localAgents, err = syncer.LoadLocalAgents(repoRoot)
					if err != nil {
						return doctor.CheckResult{Name: "Opt-in Packs & External Skills Footprint", Status: doctor.StatusWarn, Mechanism: doctor.MechArmed, Message: err.Error()}
					}
				}
				if len(extras.PackNames) == 0 && len(extras.ExternalSkillNames) == 0 && len(overlayRules) == 0 && len(localRules) == 0 && len(overlayAgents) == 0 && len(localAgents) == 0 {
					return doctor.CheckResult{
						Name:      "Opt-in Packs & External Skills Footprint",
						Status:    doctor.StatusPass,
						Mechanism: doctor.MechAbsent,
						Message:   "no opt-in packs or external skills active",
					}
				}
				var items []budget.Item
				for _, r := range extras.PackRules {
					items = append(items, budget.Item{Name: r.Name, Text: r.Content})
				}
				for _, r := range overlayRules {
					items = append(items, budget.Item{Name: r.Name, Text: r.Content})
				}
				for _, r := range localRules {
					items = append(items, budget.Item{Name: r.Name, Text: r.Content})
				}
				seenSkill := map[string]bool{}
				for _, s := range extras.PackSkills {
					if seenSkill[s.Name] {
						continue
					}
					seenSkill[s.Name] = true
					items = append(items, budget.Item{Name: s.Name, Text: s.Name + ": " + s.Description})
				}
				for _, s := range extras.RepoPackSkills {
					if seenSkill[s.Name] {
						continue
					}
					seenSkill[s.Name] = true
					items = append(items, budget.Item{Name: s.Name, Text: s.Name + ": " + s.Description})
				}
				for _, s := range extras.ExternalSkills {
					items = append(items, budget.Item{Name: s.Name, Text: s.Name + ": " + s.Description})
				}
				seenAgent := map[string]bool{}
				oversizedAgents := map[string]int{}
				var oversizedAgentLabels []string
				recordAgent := func(name, desc, body string) {
					if seenAgent[name] {
						return
					}
					seenAgent[name] = true
					items = append(items, budget.Item{Name: "agent:" + name, Text: name + ": " + desc})
					est := budget.EstimateTokens(body)
					if est > budget.MaxSingleAgentWarnTokens || len(body) > budget.MaxSingleAgentWarnBytes {
						oversizedAgents[name] = est
						oversizedAgentLabels = append(oversizedAgentLabels, fmt.Sprintf("%s=%d", name, est))
					}
				}
				for _, a := range overlayAgents {
					recordAgent(a.Name, a.Description, a.Raw)
				}
				for _, a := range extras.PackAgents {
					recordAgent(a.Name, a.Description, a.Raw)
				}
				for _, a := range extras.RepoPackAgents {
					recordAgent(a.Name, a.Description, a.Raw)
				}
				for _, a := range localAgents {
					recordAgent(a.Name, a.Description, a.Raw)
				}
				sort.Strings(oversizedAgentLabels)
				rep := budget.Measure(items)
				oversized := map[string]int{}
				packSet := map[string]bool{}
				for pName := range extras.PackRulesByPack {
					packSet[pName] = true
				}
				for pName := range extras.PackSkillsByPack {
					packSet[pName] = true
				}
				for pName := range extras.PackAgentsByPack {
					packSet[pName] = true
				}
				var packNames []string
				for pName := range packSet {
					packNames = append(packNames, pName)
				}
				sort.Strings(packNames)
				var warnLabels []string
				for _, pName := range packNames {
					var pItems []budget.Item
					for _, r := range extras.PackRulesByPack[pName] {
						pItems = append(pItems, budget.Item{Name: r.Name, Text: r.Content})
					}
					for _, s := range extras.PackSkillsByPack[pName] {
						pItems = append(pItems, budget.Item{Name: s.Name, Text: s.Name + ": " + s.Description})
					}
					for _, a := range extras.PackAgentsByPack[pName] {
						pItems = append(pItems, budget.Item{Name: "agent:" + a.Name, Text: a.Name + ": " + a.Description})
					}
					pRep := budget.Measure(pItems)
					if pRep.EstimatedTokens > budget.MaxSinglePackRuleWarnTokens {
						oversized[pName] = pRep.EstimatedTokens
						warnLabels = append(warnLabels, fmt.Sprintf("%s=%d", pName, pRep.EstimatedTokens))
					}
				}
				status := doctor.StatusPass
				mech := doctor.MechLive
				msg := fmt.Sprintf("packs=%d external_skills=%d (%d est. tokens / %d bytes)", len(extras.PackNames), len(extras.ExternalSkillNames), rep.EstimatedTokens, rep.TotalBytes)
				if len(overlayRules) > 0 || len(localRules) > 0 || len(seenAgent) > 0 {
					msg = fmt.Sprintf("packs=%d external_skills=%d agents=%d overlay_rules=%d local_rules=%d (%d est. tokens / %d bytes)", len(extras.PackNames), len(extras.ExternalSkillNames), len(seenAgent), len(overlayRules), len(localRules), rep.EstimatedTokens, rep.TotalBytes)
				}
				hint := ""
				details := map[string]any{
					"packs":           extras.PackNames,
					"external_skills": extras.ExternalSkillNames,
					"agents":          len(seenAgent),
					"overlay_rules":   len(overlayRules),
					"local_rules":     len(localRules),
					"est_tokens":      rep.EstimatedTokens,
					"bytes":           rep.TotalBytes,
				}
				if len(oversized) > 0 {
					status = doctor.StatusWarn
					mech = doctor.MechArmed
					msg += fmt.Sprintf("; oversized pack rules (>%d est. tokens): %s", budget.MaxSinglePackRuleWarnTokens, strings.Join(warnLabels, ", "))
					hint = "trim oversized overlay/custom pack rules or move deep examples into skills/reference docs"
					details["oversized_packs"] = oversized
				}
				if len(oversizedAgents) > 0 {
					status = doctor.StatusWarn
					mech = doctor.MechArmed
					msg += fmt.Sprintf("; oversized agent prompts (>%d est. tokens or >%d bytes): %s", budget.MaxSingleAgentWarnTokens, budget.MaxSingleAgentWarnBytes, strings.Join(oversizedAgentLabels, ", "))
					if hint != "" {
						hint += "; "
					}
					hint += "trim oversized agent prompts to keep subagent spawn latency low"
					details["oversized_agents"] = oversizedAgents
				}
				return doctor.CheckResult{
					Name:      "Opt-in Packs & External Skills Footprint",
					Status:    status,
					Mechanism: mech,
					Message:   msg,
					Hint:      hint,
					Details:   details,
				}
			},
		},
		doctor.CheckFunc{
			CheckID: "budget.mcp_tools",
			Fn: func(_ context.Context) doctor.CheckResult {
				if _, err := resolver.ProfilePath(); err != nil {
					return doctor.CheckResult{Name: "Active MCP Tool Schema Budget", Status: doctor.StatusFail, Mechanism: doctor.MechPresentInert, Message: err.Error()}
				}
				cp, _, cerr := cockpit.LoadClient(cockpit.LoadOptions{
					Resolver:  resolver,
					EnvLookup: os.LookupEnv,
				})
				if cerr != nil {
					return doctor.CheckResult{Name: "Active MCP Tool Schema Budget", Status: doctor.StatusFail, Mechanism: doctor.MechPresentInert, Message: cerr.Error()}
				}
				srv := mcp.NewConfiguredServer(&mcp.ServerDeps{
					Version:   version,
					RepoRoot:  repoRoot,
					Resolver:  resolver,
					Cockpit:   cp,
					EnvLookup: os.LookupEnv,
				})
				rawTools, toolCount, err := srv.ToolsListJSON()
				if err != nil {
					return doctor.CheckResult{
						Name:      "Active MCP Tool Schema Budget",
						Status:    doctor.StatusFail,
						Mechanism: doctor.MechPresentInert,
						Message:   err.Error(),
					}
				}
				estTokens := budget.EstimateJSONTokens(rawTools)
				status := doctor.StatusPass
				mech := doctor.MechLive
				msg := fmt.Sprintf("%d tool(s), %d est. tokens / %d bytes (warn >%d)", toolCount, estTokens, len(rawTools), budget.MaxActiveMCPToolWarnTokens)
				hint := ""
				if estTokens > budget.MaxActiveMCPToolWarnTokens {
					status = doctor.StatusWarn
					mech = doctor.MechArmed
					hint = "reduce configured providers/tools or trim verbose tool schemas to stay within active token budget"
				}
				return doctor.CheckResult{
					Name:      "Active MCP Tool Schema Budget",
					Status:    status,
					Mechanism: mech,
					Message:   msg,
					Hint:      hint,
					Details: map[string]any{
						"tools":      toolCount,
						"est_tokens": estTokens,
						"bytes":      len(rawTools),
						"warn_cap":   budget.MaxActiveMCPToolWarnTokens,
					},
				}
			},
		},
		doctor.CheckFunc{
			CheckID: "denylist.repo",
			Fn: func(_ context.Context) (res doctor.CheckResult) {
				if !hasRepo {
					return doctor.CheckResult{
						Name:      "Repo PII & Secret Denylist",
						Status:    doctor.StatusSkip,
						Mechanism: doctor.MechAbsent,
						Message:   "not inside a repository; pass --repo <path>",
					}
				}
				isPrivateRepo := false
				publicRepo := false
				allowAIAttribution := false
				var ignorePatterns []string
				opskitPath := filepath.Join(repoRoot, ".opskit.yaml")
				if raw, rerr := os.ReadFile(opskitPath); rerr == nil {
					parsed, perr := formats.LoadOpskitYAML(raw)
					if perr != nil {
						return doctor.CheckResult{
							Name:      "Repo PII & Secret Denylist",
							Status:    doctor.StatusFail,
							Mechanism: doctor.MechPresentInert,
							Message:   fmt.Sprintf("parse .opskit.yaml: %v", perr),
						}
					}
					publicRepo = parsed.PublicRepo
					if !parsed.PublicRepo {
						isPrivateRepo = true
						if parsed.Policy != nil {
							ignorePatterns = denylist.ExpandLocalSkillIgnorePatterns(parsed.Policy.DenylistIgnore, harness.RepoSkillLockPrefixes(adapters))
						}
					}
					if parsed.Policy != nil {
						allowAIAttribution = parsed.Policy.AllowAIAttribution
					}
				} else if !os.IsNotExist(rerr) {
					return doctor.CheckResult{
						Name:      "Repo PII & Secret Denylist",
						Status:    doctor.StatusFail,
						Mechanism: doctor.MechPresentInert,
						Message:   fmt.Sprintf("read .opskit.yaml: %v", rerr),
					}
				}

				terms, _, terr := gitgate.ResolveTerms(resolver, repoRoot, publicRepo)
				if terr != nil {
					return doctor.CheckResult{
						Name:      "Repo PII & Secret Denylist",
						Status:    doctor.StatusFail,
						Mechanism: doctor.MechPresentInert,
						Message:   fmt.Sprintf("private terms list unavailable: %v", terr),
						Hint:      "fix or unset private_terms_file in profile.yaml (or OPSKIT_DENYLIST_LITERALS); git-gate refuses while it is unusable",
					}
				}
				scan, err := denylist.ScanGitRepo(repoRoot, denylist.Options{
					StrictCredentials:  true,
					AllowAIAttribution: allowAIAttribution,
					Terms:              terms,
				})
				if err != nil {
					return doctor.CheckResult{Name: "Repo PII & Secret Denylist", Status: doctor.StatusFail, Mechanism: doctor.MechPresentInert, Message: err.Error()}
				}
				if len(scan.Gone) > 0 {
					// A file deleted between git's listing and the read is not a finding, and not
					// a failed check; say which files the privacy scan could not check. The list is
					// bounded (a sparse checkout can leave thousands absent); the count is exact.
					defer func() {
						res.Message += fmt.Sprintf("; %d listed file(s) no longer existed when read and were not scanned", len(scan.Gone))
						if res.Details == nil {
							res.Details = map[string]any{}
						}
						gone := append([]string(nil), scan.Gone...)
						sort.Strings(gone)
						if len(gone) > maxGoneFilesListed {
							res.Details["gone_count"] = len(gone)
							gone = gone[:maxGoneFilesListed]
						}
						res.Details["gone_files"] = gone
					}()
				}
				findings := scan.Findings
				if len(findings) > 0 {
					// In explicitly private enrolled repos (public_repo: false), hard-fail on
					// credentials/keys/attribution/literals and warn on private-IP/path/email hits.
					// policy.denylist_ignore (Option B, private repos only) suppresses non-credential
					// scrubs and downgrades matching pre-existing credential hits from fail -> warn.

					formatFinding := func(f denylist.Finding, sev string, ignored bool) map[string]any {
						msg := f.Message
						if ignored {
							msg += " (acknowledged via policy.denylist_ignore; git-gate pre-commit still enforces strict credentials)"
						}
						m := map[string]any{
							"file":     f.File,
							"line":     f.Line,
							"scrub":    f.Scrub,
							"message":  msg,
							"severity": sev,
						}
						if ignored {
							m["ignored_by_policy"] = true
						}
						return m
					}

					if isPrivateRepo {
						var hard []denylist.Finding
						var ignoredCreds []denylist.Finding
						var advisory []denylist.Finding
						var formatted []map[string]any
						suppressedNonCred := 0

						for _, f := range findings {
							matchedIgnore := len(ignorePatterns) > 0 && denylist.MatchIgnorePath(f.File, ignorePatterns)
							isCred := denylist.IsCredentialScrub(f.Scrub)
							if matchedIgnore {
								if !isCred {
									suppressedNonCred++
									continue
								}
								ignoredCreds = append(ignoredCreds, f)
								formatted = append(formatted, formatFinding(f, "warn", true))
								continue
							}
							if !isCred {
								advisory = append(advisory, f)
								formatted = append(formatted, formatFinding(f, "warn", false))
								continue
							}
							hard = append(hard, f)
							formatted = append(formatted, formatFinding(f, "error", false))
						}

						if len(hard) > 0 {
							return doctor.CheckResult{
								Name:      "Repo PII & Secret Denylist",
								Status:    doctor.StatusFail,
								Mechanism: doctor.MechArmed,
								Message:   fmt.Sprintf("%d credential/strict denylist finding(s) (%d surfaced); first at %s:%d [%s]", len(hard), len(formatted), hard[0].File, hard[0].Line, hard[0].Scrub),
								Details: map[string]any{
									"total_findings":       len(formatted),
									"hard_findings":        len(hard),
									"ignored_cred_warns":   len(ignoredCreds),
									"suppressed_non_creds": suppressedNonCred,
									"findings":             formatted,
								},
							}
						}
						if len(ignoredCreds) > 0 || len(advisory) > 0 {
							msg := ""
							hint := ""
							if len(ignoredCreds) > 0 {
								msg = fmt.Sprintf("%d credential finding(s) acknowledged via policy.denylist_ignore (%d total warning(s)); first at %s:%d [%s]",
									len(ignoredCreds), len(formatted), ignoredCreds[0].File, ignoredCreds[0].Line, ignoredCreds[0].Scrub)
								hint = "git-gate pre-commit still enforces strict credentials on newly staged changes; review ignored paths regularly"
							} else {
								msg = fmt.Sprintf("%d private-repo advisory finding(s) (0 credentials); first at %s:%d [%s]",
									len(advisory), advisory[0].File, advisory[0].Line, advisory[0].Scrub)
								hint = "private_repo mode warns on private IPv4/home-path/email hits; scrub before making repo public"
							}
							return doctor.CheckResult{
								Name:      "Repo PII & Secret Denylist",
								Status:    doctor.StatusWarn,
								Mechanism: doctor.MechArmed,
								Message:   msg,
								Hint:      hint,
								Details: map[string]any{
									"total_findings":       len(formatted),
									"ignored_cred_warns":   len(ignoredCreds),
									"suppressed_non_creds": suppressedNonCred,
									"findings":             formatted,
								},
							}
						}
						return doctor.CheckResult{
							Name:      "Repo PII & Secret Denylist",
							Status:    doctor.StatusPass,
							Mechanism: doctor.MechLive,
							Message:   fmt.Sprintf("0 active PII/secret denylist findings (%d non-credential hit(s) ignored via policy.denylist_ignore)", suppressedNonCred),
							Details: map[string]any{
								"suppressed_non_creds": suppressedNonCred,
							},
						}
					}

					allFormatted := make([]map[string]any, 0, len(findings))
					for _, f := range findings {
						allFormatted = append(allFormatted, formatFinding(f, "error", false))
					}
					return doctor.CheckResult{
						Name:      "Repo PII & Secret Denylist",
						Status:    doctor.StatusFail,
						Mechanism: doctor.MechArmed,
						Message:   fmt.Sprintf("%d denylist finding(s); first at %s:%d [%s]", len(findings), findings[0].File, findings[0].Line, findings[0].Scrub),
						Details: map[string]any{
							"total_findings": len(findings),
							"findings":       allFormatted,
						},
					}
				}
				return doctor.CheckResult{
					Name:      "Repo PII & Secret Denylist",
					Status:    doctor.StatusPass,
					Mechanism: doctor.MechLive,
					Message:   "0 PII/secret denylist findings",
				}
			},
		},
		doctor.CheckFunc{
			CheckID: "equip.secrets",
			Fn: func(ctx context.Context) doctor.CheckResult {
				equipPath, err := resolver.EquipPath()
				if err != nil {
					return doctor.CheckResult{Name: "Equip Secret Refs", Status: doctor.StatusWarn, Mechanism: doctor.MechAbsent, Message: err.Error()}
				}
				raw, err := os.ReadFile(equipPath)
				if err != nil {
					if os.IsNotExist(err) {
						return doctor.CheckResult{
							Name:      "Equip Secret Refs",
							Status:    doctor.StatusPass,
							Mechanism: doctor.MechAbsent,
							Message:   "no equip.yaml configured (standalone offline mode)",
						}
					}
					if os.IsPermission(err) {
						return doctor.CheckResult{
							Name:      "Equip Secret Refs",
							Status:    doctor.StatusWarn,
							Mechanism: doctor.MechArmed,
							Message:   "equip.yaml unreadable due to permissions",
							Hint:      "check permissions on equip.yaml (expected 0600)",
						}
					}
					return doctor.CheckResult{Name: "Equip Secret Refs", Status: doctor.StatusFail, Mechanism: doctor.MechPresentInert, Message: err.Error()}
				}
				cfg, err := formats.LoadEquipYAML(raw)
				if err != nil {
					return doctor.CheckResult{Name: "Equip Secret Refs", Status: doctor.StatusFail, Mechanism: doctor.MechPresentInert, Message: err.Error()}
				}
				checks := secReg.CheckAll(ctx, cfg.Secrets)
				var met, unmet, reserved int
				for _, ch := range checks {
					switch ch.State {
					case secrets.StateMet:
						met++
					case secrets.StateUnmet:
						unmet++
					case secrets.StateReserved:
						reserved++
					}
				}
				if unmet > 0 || reserved > 0 {
					return doctor.CheckResult{
						Name:      "Equip Secret Refs",
						Status:    doctor.StatusWarn,
						Mechanism: doctor.MechArmed,
						Message:   fmt.Sprintf("%d met, %d unmet, %d reserved (of %d secret refs)", met, unmet, reserved, len(checks)),
						Hint:      "run `opskit equip check` for details",
					}
				}
				return doctor.CheckResult{
					Name:      "Equip Secret Refs",
					Status:    doctor.StatusPass,
					Mechanism: doctor.MechLive,
					Message:   fmt.Sprintf("%d secret ref(s) verified", met),
				}
			},
		},
		doctor.CheckFunc{
			CheckID: "schemas.embedded",
			Fn: func(_ context.Context) doctor.CheckResult {
				if len(schema.OpskitBytes) == 0 || len(schema.EquipBytes) == 0 || len(schema.KitLockBytes) == 0 || len(schema.ProfileBytes) == 0 || len(schema.ProvidersBytes) == 0 || len(schema.AdoptPlanBytes) == 0 || len(schema.AdoptRulesBytes) == 0 || len(schema.FleetBytes) == 0 || len(schema.RepoOverrideBytes) == 0 {
					return doctor.CheckResult{Name: "Embedded Schemas", Status: doctor.StatusFail, Mechanism: doctor.MechPresentInert, Message: "missing embedded schema bytes"}
				}
				return doctor.CheckResult{
					Name:      "Embedded Schemas",
					Status:    doctor.StatusPass,
					Mechanism: doctor.MechLive,
					Message:   "9 embedded JSON schemas present",
				}
			},
		},
		doctor.NewSecretCanaryCheck(repoRoot, homeDir),
		doctor.NewSyncDriftCheck(engine, syncOpts),
		doctor.NewHooksWiringCheck(adapters, target, exec.LookPath),
		doctor.NewGitGateHooksCheck(repoRoot, hasRepo),
		doctor.NewPrivateTermsCheck(repoRoot, hasRepo, resolver),
		doctor.NewDocsLintCheck(repoRoot, hasRepo),
		doctor.NewRulesReachabilityCheck(adapters, target, resolver),
		doctor.NewRulesSizeCheck(adapters, target, resolver),
		doctor.NewRulesRefsCheck(repoRoot, hasRepo),
		doctor.NewGitSymlinksCheck(repoRoot, hasRepo),
		doctor.NewStrayHarnessFilesCheck(adapters, repoRoot, resolver),
	)
	for _, hc := range doctor.NewHarnessChecks(adapters, target) {
		runner.Register(hc)
	}
	for _, fc := range doctor.NewHookFloorChecks(adapters, target, exec.LookPath) {
		runner.Register(fc)
	}
	cfgDir, _ := resolver.ConfigDir()
	dataDir, _ := resolver.DataDir()
	runner.Register(doctor.NewApprovalsCheck(adapters, target, dataDir))
	for _, dc := range doctor.NewDaemonChecksWithConfig(context.Background(), resolver, cfgDir, dataDir, homeDir, doctor.DaemonHealthConfig{
		Version:       version,
		Commit:        commit,
		CLISHA256Func: daemon.CurrentBinarySHA256,
		RepoRoot:      repoRoot,
		LookPath:      exec.LookPath,
		SecretsReg:    secReg,
	}) {
		runner.Register(dc)
	}
	for _, cc := range doctor.NewCockpitChecks(cockpitCheckOptions(resolver, dataDir)) {
		runner.Register(cc)
	}
	return runner
}

// cockpitCheckOptions wires doctor's Cockpit checks for this machine: the one
// wiring that `opskit doctor` and `opskit cockpit status` share.
func cockpitCheckOptions(resolver paths.Resolver, dataDir string) doctor.CockpitCheckOptions {
	return doctor.CockpitCheckOptions{
		Load: func() (*cockpit.Client, cockpit.Config, error) {
			return cockpit.LoadClient(cockpit.LoadOptions{Resolver: resolver, EnvLookup: os.LookupEnv})
		},
		DataDir: dataDir,
		Delivery: func(recentSince time.Time) store.DeliverySummary {
			msgPath, mErr := resolver.MessagesDBPath()
			memPath, eErr := resolver.MemoryDBPath()
			if mErr != nil || eErr != nil {
				return store.DeliverySummary{}
			}
			return store.ReadDeliverySummary(msgPath, memPath, recentSince)
		},
	}
}

// machineDoctorSummary runs doctor's machine-scope checks (the runner built with
// no repository) and reduces the report to the shareable summary the daemon
// pushes with the node inventory.
func machineDoctorSummary(homeDir string, resolver paths.Resolver) func(context.Context) (cockpitapi.DoctorSummary, error) {
	return func(ctx context.Context) (cockpitapi.DoctorSummary, error) {
		runner := buildDoctorRunner("", false, homeDir, resolver, loadSecretRegistry(resolver, ""))
		return doctor.PushSummary(runner.RunAll(ctx)), nil
	}
}
