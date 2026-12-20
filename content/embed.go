// Package content embeds the portable baseline rules and core SKILL.md bundles.
// Beat 2 Track 1C authors the full 4 core rules and ~9 core skills here.
package content

import (
	"embed"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/paths"
)

//go:embed rules skills packs
var Embedded embed.FS

// MaxSkillAssetBytes caps individual non-SKILL.md files bundled inside a skill directory.
const MaxSkillAssetBytes = 5 << 20

// Rule represents one embedded baseline rule document.
type Rule struct {
	Name    string
	Content string
}

// SkillAsset represents an auxiliary file bundled inside a skill directory (e.g., references/, scripts/).
type SkillAsset struct {
	RelPath string
	Content []byte
	Mode    os.FileMode
}

// Skill represents one SKILL.md bundle, its parsed frontmatter metadata, and any bundled assets.
type Skill struct {
	Name        string
	DirName     string
	Description string
	Metadata    string
	Content     string
	Assets      []SkillAsset
}

// Pack represents an opt-in domain or stack pack bundling optional rules, skills, and agents.
type Pack struct {
	Name   string
	Rules  []Rule
	Skills []Skill
	Agents []Agent
}

// LoadRules returns all embedded baseline rules sorted by filename.
func LoadRules() ([]Rule, error) {
	entries, err := fs.Glob(Embedded, "rules/*.md")
	if err != nil {
		return nil, fmt.Errorf("glob embedded rules: %w", err)
	}
	sort.Strings(entries)
	out := make([]Rule, 0, len(entries))
	for _, p := range entries {
		raw, err := Embedded.ReadFile(p)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", p, err)
		}
		out = append(out, Rule{
			Name:    path.Base(p),
			Content: string(raw),
		})
	}
	return out, nil
}

// LoadSkills returns all embedded SKILL.md bundles (and any bundled assets) sorted by skill directory name.
func LoadSkills() ([]Skill, error) {
	entries, err := fs.Glob(Embedded, "skills/*/SKILL.md")
	if err != nil {
		return nil, fmt.Errorf("glob embedded skills: %w", err)
	}
	sort.Strings(entries)
	out := make([]Skill, 0, len(entries))
	for _, p := range entries {
		sk, err := LoadSkillDirFS(Embedded, path.Dir(p))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		out = append(out, sk)
	}
	return out, nil
}

// LoadSkillDirFS loads a skill bundle (SKILL.md + auxiliary assets) from fsys at dir.
func LoadSkillDirFS(fsys fs.FS, dir string) (Skill, error) {
	cleanDir := path.Clean(strings.TrimSuffix(strings.ReplaceAll(dir, `\`, `/`), "/"))
	if cleanDir == "" {
		cleanDir = "."
	}
	skillPath := "SKILL.md"
	if cleanDir != "." {
		skillPath = path.Join(cleanDir, "SKILL.md")
	}
	raw, _, err := ReadBoundedFSFile(fsys, skillPath, MaxSkillAssetBytes)
	if err != nil {
		return Skill{}, fmt.Errorf("read %s: %w", skillPath, err)
	}
	var assets []SkillAsset
	err = fs.WalkDir(fsys, cleanDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("skill dir %s contains symlink %s (symlinks disallowed)", cleanDir, p)
		}
		rel := p
		if cleanDir != "." {
			if p == cleanDir {
				return nil
			}
			rel = strings.TrimPrefix(p, cleanDir+"/")
		}
		if rel == "." || rel == "" {
			return nil
		}
		if isHiddenSkillRel(rel) {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() || rel == "SKILL.md" {
			return nil
		}
		if !IsSafeSkillRelPath(rel) {
			return fmt.Errorf("invalid skill asset path %q", rel)
		}
		data, perm, err := ReadBoundedFSFile(fsys, p, MaxSkillAssetBytes)
		if err != nil {
			return fmt.Errorf("read skill asset %s: %w", rel, err)
		}
		assets = append(assets, SkillAsset{
			RelPath: rel,
			Content: data,
			Mode:    normalizeSkillAssetMode(rel, perm),
		})
		return nil
	})
	if err != nil {
		return Skill{}, err
	}
	return assembleSkill(string(raw), assets)
}

// LoadSkillDirOS loads a skill bundle from an on-disk directory, rejecting symlinks on root->dir and all descendants.
func LoadSkillDirOS(root, dir string) (Skill, error) {
	if err := paths.RejectSymlinks(root, dir); err != nil {
		return Skill{}, err
	}
	dirInfo, err := os.Lstat(dir)
	if err != nil {
		return Skill{}, err
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 {
		return Skill{}, fmt.Errorf("skill dir %s is a symlink (symlinks disallowed)", dir)
	}
	if !dirInfo.IsDir() {
		return Skill{}, fmt.Errorf("skill path %s is not a directory", dir)
	}
	skillPath := filepath.Join(dir, "SKILL.md")
	raw, _, err := ReadBoundedOSFile(skillPath, MaxSkillAssetBytes)
	if err != nil {
		return Skill{}, fmt.Errorf("read skill %s: %w", skillPath, err)
	}
	assets, err := LoadSkillAssetsOS(dir)
	if err != nil {
		return Skill{}, err
	}
	return assembleSkill(string(raw), assets)
}

// LoadSkillTreeOS loads all <skillsDir>/*/SKILL.md bundles under root, rejecting symlinks,
// hidden directories, non-regular files, and duplicate skill frontmatter names.
func LoadSkillTreeOS(root, skillsDir string) ([]Skill, error) {
	if err := paths.RejectSymlinks(root, skillsDir); err != nil {
		return nil, err
	}
	dirInfo, err := os.Lstat(skillsDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("stat skills dir %s: %w", skillsDir, err)
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("skills dir %s is a symlink (symlinks disallowed)", skillsDir)
	}
	if !dirInfo.IsDir() {
		return nil, fmt.Errorf("skills path %s is not a directory", skillsDir)
	}
	entries, err := os.ReadDir(skillsDir)
	if err != nil {
		return nil, fmt.Errorf("read skills dir %s: %w", skillsDir, err)
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Name() < entries[j].Name()
	})
	var out []Skill
	seen := make(map[string]bool)
	for _, entry := range entries {
		name := entry.Name()
		subDir := filepath.Join(skillsDir, name)
		subInfo, err := os.Lstat(subDir)
		if err != nil {
			return nil, fmt.Errorf("stat skill dir %s: %w", subDir, err)
		}
		if subInfo.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("skill path %s is a symlink (symlinks disallowed)", subDir)
		}
		if !subInfo.IsDir() {
			if !subInfo.Mode().IsRegular() {
				return nil, fmt.Errorf("skill path %s is not a regular file", subDir)
			}
			if !strings.HasPrefix(name, ".") {
				return nil, fmt.Errorf("skill path %s is not a directory", subDir)
			}
			continue
		}
		if strings.HasPrefix(name, ".") {
			if err := verifyDirNoSymlinksOrSpecials("skill", subDir); err != nil {
				return nil, err
			}
			continue
		}
		skillFile := filepath.Join(subDir, "SKILL.md")
		if fInfo, ferr := os.Lstat(skillFile); ferr != nil {
			if errors.Is(ferr, os.ErrNotExist) {
				if err := verifyDirNoSymlinksOrSpecials("skill", subDir); err != nil {
					return nil, err
				}
				continue
			}
			return nil, fmt.Errorf("stat skill %s: %w", skillFile, ferr)
		} else if fInfo.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("skill %s is a symlink (symlinks disallowed)", skillFile)
		} else if fInfo.IsDir() {
			if err := verifyDirNoSymlinksOrSpecials("skill", subDir); err != nil {
				return nil, err
			}
			continue
		}
		sk, err := LoadSkillDirOS(root, subDir)
		if err != nil {
			return nil, fmt.Errorf("skill %s: %w", subDir, err)
		}
		sk.DirName = name
		if seen[sk.Name] {
			return nil, fmt.Errorf("duplicate skill %q in %s", sk.Name, skillsDir)
		}
		seen[sk.Name] = true
		out = append(out, sk)
	}
	return out, nil
}

// LoadSkillAssetsOS walks dir and loads all non-hidden, non-symlink regular auxiliary asset files (excluding SKILL.md).
func LoadSkillAssetsOS(dir string) ([]SkillAsset, error) {
	var assets []SkillAsset
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("skill dir %s contains symlink %s (symlinks disallowed)", dir, p)
		}
		relOS, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		rel := filepath.ToSlash(relOS)
		if rel == "." || rel == "" {
			return nil
		}
		if isHiddenSkillRel(rel) {
			if info.IsDir() {
				if err := verifyDirNoSymlinksOrSpecials("skill", p); err != nil {
					return err
				}
				return filepath.SkipDir
			}
			if !info.Mode().IsRegular() {
				return fmt.Errorf("skill dir %s contains non-regular file %s", dir, p)
			}
			return nil
		}
		if info.IsDir() || rel == "SKILL.md" {
			return nil
		}
		if !IsSafeSkillRelPath(rel) {
			return fmt.Errorf("invalid skill asset path %q", rel)
		}
		data, perm, err := ReadBoundedOSFile(p, MaxSkillAssetBytes)
		if err != nil {
			return fmt.Errorf("skill asset %s: %w", rel, err)
		}
		assets = append(assets, SkillAsset{
			RelPath: rel,
			Content: data,
			Mode:    normalizeSkillAssetMode(rel, perm),
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(assets, func(i, j int) bool {
		return assets[i].RelPath < assets[j].RelPath
	})
	return assets, nil
}

// ReadBoundedOSFile reads a regular non-symlink OS file bounded by maxBytes.
func ReadBoundedOSFile(p string, maxBytes int64) ([]byte, os.FileMode, error) {
	info, err := os.Lstat(p)
	if err != nil {
		return nil, 0, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, 0, fmt.Errorf("%s is a symlink (symlinks disallowed)", p)
	}
	if !info.Mode().IsRegular() {
		return nil, 0, fmt.Errorf("%s is not a regular file", p)
	}
	if info.Size() > maxBytes {
		return nil, 0, fmt.Errorf("%s exceeds %d byte cap", p, maxBytes)
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	fInfo, err := f.Stat()
	if err != nil {
		return nil, 0, err
	}
	if !fInfo.Mode().IsRegular() {
		return nil, 0, fmt.Errorf("%s is not a regular file", p)
	}
	if fInfo.Size() > maxBytes {
		return nil, 0, fmt.Errorf("%s exceeds %d byte cap", p, maxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, 0, err
	}
	if int64(len(data)) > maxBytes {
		return nil, 0, fmt.Errorf("%s exceeds %d byte cap", p, maxBytes)
	}
	return data, fInfo.Mode().Perm(), nil
}

// ReadBoundedFSFile reads a regular non-symlink fs.FS file bounded by maxBytes.
func ReadBoundedFSFile(fsys fs.FS, p string, maxBytes int64) ([]byte, os.FileMode, error) {
	f, err := fsys.Open(p)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, 0, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, 0, fmt.Errorf("%s is a symlink (symlinks disallowed)", p)
	}
	if !info.Mode().IsRegular() {
		return nil, 0, fmt.Errorf("%s is not a regular file", p)
	}
	if info.Size() > maxBytes {
		return nil, 0, fmt.Errorf("%s exceeds %d byte cap", p, maxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, 0, err
	}
	if int64(len(data)) > maxBytes {
		return nil, 0, fmt.Errorf("%s exceeds %d byte cap", p, maxBytes)
	}
	return data, info.Mode().Perm(), nil
}

func normalizeSkillAssetMode(rel string, perm os.FileMode) os.FileMode {
	if perm&0o111 != 0 || strings.HasSuffix(strings.ToLower(rel), ".sh") {
		return 0o755
	}
	return 0o644
}

func assembleSkill(rawMD string, assets []SkillAsset) (Skill, error) {
	name, desc, err := ParseSkillFrontmatter(rawMD)
	if err != nil {
		return Skill{}, err
	}
	sort.Slice(assets, func(i, j int) bool {
		return assets[i].RelPath < assets[j].RelPath
	})
	return Skill{
		Name:        name,
		Description: desc,
		Metadata:    name + ": " + desc,
		Content:     rawMD,
		Assets:      assets,
	}, nil
}

func isHiddenSkillRel(rel string) bool {
	for _, seg := range strings.Split(rel, "/") {
		if strings.HasPrefix(seg, ".") {
			return true
		}
	}
	return false
}

// IsSafeSkillRelPath reports whether rel is a clean, non-traversal relative asset path
// inside a skill directory (excluding SKILL.md and hidden dot-segments).
func IsSafeSkillRelPath(rel string) bool {
	if rel == "" || rel == "SKILL.md" || strings.HasPrefix(rel, "/") || strings.Contains(rel, `\`) {
		return false
	}
	clean := path.Clean(rel)
	if clean != rel || clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return false
	}
	return !isHiddenSkillRel(clean)
}

// ParseSkillFrontmatter extracts and validates name and description from SKILL.md YAML frontmatter,
// supporting closing `---` followed by newline or at EOF.
func ParseSkillFrontmatter(doc string) (string, string, error) {
	norm := strings.ReplaceAll(doc, "\r\n", "\n")
	if !strings.HasPrefix(norm, "---\n") {
		return "", "", fmt.Errorf("missing YAML frontmatter opening ---")
	}
	rest := norm[4:]
	var fmBody string
	if idx := strings.Index(rest, "\n---\n"); idx >= 0 {
		fmBody = rest[:idx]
	} else if strings.HasSuffix(rest, "\n---") {
		fmBody = strings.TrimSuffix(rest, "\n---")
	} else {
		return "", "", fmt.Errorf("missing YAML frontmatter closing ---")
	}

	var fm struct {
		Name        string `yaml:"name"`
		Description string `yaml:"description"`
	}
	if err := yaml.Unmarshal([]byte(fmBody), &fm); err != nil {
		return "", "", fmt.Errorf("parse frontmatter: %w", err)
	}
	if strings.TrimSpace(fm.Name) == "" || strings.TrimSpace(fm.Description) == "" {
		return "", "", fmt.Errorf("frontmatter requires non-empty name and description")
	}
	return strings.TrimSpace(fm.Name), strings.TrimSpace(fm.Description), nil
}

// ListPacks returns all embedded official pack names sorted alphabetically.
func ListPacks() ([]string, error) {
	entries, err := fs.ReadDir(Embedded, "packs")
	if err != nil {
		return nil, fmt.Errorf("read embedded packs: %w", err)
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() && formats.IsSafeKebabID(e.Name()) {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	return names, nil
}

// LoadPack loads one embedded official pack by name.
func LoadPack(name string) (Pack, error) {
	clean := strings.TrimSpace(name)
	if !formats.IsSafeKebabID(clean) {
		return Pack{}, fmt.Errorf("invalid pack name %q", name)
	}
	root := "packs/" + clean
	info, err := fs.Stat(Embedded, root)
	if err != nil || !info.IsDir() {
		return Pack{}, fmt.Errorf("unknown pack %q", name)
	}
	return loadPackFromFS(clean, Embedded, root)
}

// LoadPackDir loads an operator-provided local pack from dir (rejecting symlinks and non-regular files).
func LoadPackDir(name, dir string) (Pack, error) {
	clean := strings.TrimSpace(name)
	if !formats.IsSafeKebabID(clean) {
		return Pack{}, fmt.Errorf("invalid pack name %q", name)
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return Pack{}, fmt.Errorf("resolve pack dir %s: %w", dir, err)
	}
	if parent := filepath.Dir(absDir); parent != absDir {
		if err := paths.RejectSymlinksOnly(parent, absDir); err != nil {
			return Pack{}, fmt.Errorf("inspect pack dir %s: %w", dir, err)
		}
	}
	skillsDir := filepath.Join(absDir, "skills")
	agentsDir := filepath.Join(absDir, "agents")
	if err := filepath.WalkDir(absDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("pack %q contains symlink %s (symlinks disallowed)", name, p)
		}
		if p == skillsDir {
			if !info.IsDir() {
				return fmt.Errorf("pack %q skills path %s is not a directory", name, p)
			}
			return filepath.SkipDir
		}
		if p == agentsDir {
			if !info.IsDir() {
				return fmt.Errorf("pack %q agents path %s is not a directory", name, p)
			}
			return filepath.SkipDir
		}
		if !info.IsDir() && !info.Mode().IsRegular() {
			return fmt.Errorf("pack %q contains non-regular file %s", name, p)
		}
		return nil
	}); err != nil {
		return Pack{}, fmt.Errorf("inspect pack dir %s: %w", dir, err)
	}

	pk := Pack{Name: clean}
	rulesDir := filepath.Join(absDir, "rules")
	if entries, rErr := os.ReadDir(rulesDir); rErr == nil {
		var ruleNames []string
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".md") {
				ruleNames = append(ruleNames, e.Name())
			}
		}
		sort.Strings(ruleNames)
		for _, rName := range ruleNames {
			rp := filepath.Join(rulesDir, rName)
			raw, _, err := ReadBoundedOSFile(rp, MaxSkillAssetBytes)
			if err != nil {
				return Pack{}, fmt.Errorf("read pack %s rule %s: %w", clean, rp, err)
			}
			pk.Rules = append(pk.Rules, Rule{
				Name:    "pack-" + clean + "-" + rName,
				Content: string(raw),
			})
		}
	} else if !errors.Is(rErr, os.ErrNotExist) {
		return Pack{}, fmt.Errorf("read pack %s rules: %w", clean, rErr)
	}

	skills, err := LoadSkillTreeOS(absDir, skillsDir)
	if err != nil {
		return Pack{}, fmt.Errorf("pack %s skills: %w", clean, err)
	}
	pk.Skills = skills

	agents, err := LoadAgentTreeOS(absDir, agentsDir)
	if err != nil {
		return Pack{}, fmt.Errorf("pack %s agents: %w", clean, err)
	}
	for i := range agents {
		agents[i].Source = "pack:" + clean
	}
	pk.Agents = agents
	return pk, nil
}

func verifyDirNoSymlinksOrSpecials(kind, dir string) error {
	return filepath.WalkDir(dir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%s path %s contains symlink %s (symlinks disallowed)", kind, dir, p)
		}
		if !info.IsDir() && !info.Mode().IsRegular() {
			return fmt.Errorf("%s path %s contains non-regular file %s", kind, dir, p)
		}
		return nil
	})
}

func loadPackFromFS(name string, fsys fs.FS, root string) (Pack, error) {
	pk := Pack{Name: name}

	rulesPattern := "rules/*.md"
	skillsPattern := "skills/*/SKILL.md"
	agentsDir := "agents"
	if root != "." && root != "" {
		rulesPattern = root + "/" + rulesPattern
		skillsPattern = root + "/" + skillsPattern
		agentsDir = root + "/agents"
	}

	ruleMatches, err := fs.Glob(fsys, rulesPattern)
	if err != nil {
		return Pack{}, fmt.Errorf("glob pack %s rules: %w", name, err)
	}
	sort.Strings(ruleMatches)
	for _, p := range ruleMatches {
		raw, err := fs.ReadFile(fsys, p)
		if err != nil {
			return Pack{}, fmt.Errorf("read pack %s rule %s: %w", name, p, err)
		}
		pk.Rules = append(pk.Rules, Rule{
			Name:    "pack-" + name + "-" + path.Base(p),
			Content: string(raw),
		})
	}

	skillMatches, err := fs.Glob(fsys, skillsPattern)
	if err != nil {
		return Pack{}, fmt.Errorf("glob pack %s skills: %w", name, err)
	}
	sort.Strings(skillMatches)
	for _, p := range skillMatches {
		sk, err := LoadSkillDirFS(fsys, path.Dir(p))
		if err != nil {
			return Pack{}, fmt.Errorf("pack %s skill %s: %w", name, p, err)
		}
		pk.Skills = append(pk.Skills, sk)
	}

	agents, err := LoadAgentTreeFS(fsys, agentsDir)
	if err != nil {
		return Pack{}, fmt.Errorf("pack %s agents: %w", name, err)
	}
	for i := range agents {
		agents[i].Source = "pack:" + name
	}
	pk.Agents = agents
	return pk, nil
}
