// Command noticegen writes THIRD_PARTY_NOTICES: the licence and notice files
// of every module linked into the released binary, for every platform that
// .goreleaser.yaml builds. Run it from the repository root:
//
//	go run ./internal/noticegen -o THIRD_PARTY_NOTICES
//
// The set of modules is computed with `go list -deps`, never written by hand.
// notices_test.go fails when the committed file no longer matches that set.
package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	rule      = "================================================================================"
	goStdName = "Go standard library"
)

// noticeFile matches the files a module ships to carry its terms.
var noticeFile = regexp.MustCompile(`(?i)^(licen[cs]e|notice|copying|patents)([-._].*)?$`)

type module struct {
	Path, Version, Dir string
}

type target struct{ GOOS, GOARCH string }

// targets reads the build matrix from .goreleaser.yaml (goos x goarch minus ignore).
func targets(file string) ([]target, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var cfg struct {
		Builds []struct {
			GOOS   []string `yaml:"goos"`
			GOARCH []string `yaml:"goarch"`
			Ignore []target `yaml:"ignore"`
		} `yaml:"builds"`
	}
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return nil, err
	}
	var out []target
	for _, b := range cfg.Builds {
		for _, o := range b.GOOS {
			for _, a := range b.GOARCH {
				skip := false
				for _, ig := range b.Ignore {
					skip = skip || (ig.GOOS == o && ig.GOARCH == a)
				}
				if !skip {
					out = append(out, target{o, a})
				}
			}
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s lists no build targets", file)
	}
	return out, nil
}

// linked returns the union, over all targets, of the non-main modules the
// opskit binary links (the standard library has no module and is handled apart).
func linked(root string, ts []target) ([]module, error) {
	seen := map[string]module{}
	for _, t := range ts {
		cmd := exec.Command("go", "list", "-deps", "-f",
			"{{with .Module}}{{if not .Main}}{{.Path}}|{{.Version}}|{{.Dir}}{{end}}{{end}}", "./cmd/opskit")
		cmd.Dir = root
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS="+t.GOOS, "GOARCH="+t.GOARCH)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			return nil, fmt.Errorf("go list for %s/%s: %v: %s", t.GOOS, t.GOARCH, err, stderr.String())
		}
		for _, line := range strings.Split(string(out), "\n") {
			if p := strings.Split(strings.TrimSpace(line), "|"); len(p) == 3 {
				seen[p[0]] = module{p[0], p[1], p[2]}
			}
		}
	}
	mods := make([]module, 0, len(seen))
	for _, m := range seen {
		mods = append(mods, m)
	}
	sort.Slice(mods, func(i, j int) bool { return mods[i].Path < mods[j].Path })
	return mods, nil
}

// noticeFiles returns the licence files directly in dir, sorted by name, with
// text normalised to LF and no trailing blanks so the output is stable on every OS.
func noticeFiles(dir string) (names []string, texts map[string]string, err error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, err
	}
	texts = map[string]string{}
	for _, e := range entries {
		if e.IsDir() || !noticeFile.MatchString(e.Name()) {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, nil, err
		}
		names = append(names, e.Name())
		texts[e.Name()] = markAddresses(normalise(string(raw)))
	}
	sort.Strings(names)
	return names, texts, nil
}

func normalise(s string) string {
	s = strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\r", "\n")
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = strings.TrimRight(l, " \t")
	}
	return strings.TrimRight(strings.Join(lines, "\n"), "\n") + "\n"
}

// address finds the author addresses in third-party copyright lines.
var address = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)

// markAddresses tags each line that carries an author address with the
// repository's hygiene marker, so internal/denylist accepts the verbatim
// copyright line. The marker is not part of the licence text.
func markAddresses(s string) string {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		if address.MatchString(l) {
			lines[i] = l + "  [export-denylist: ok]"
		}
	}
	return strings.Join(lines, "\n")
}

func section(b *strings.Builder, title, name, text string) {
	fmt.Fprintf(b, "%s\n%s\nFile: %s\n%s\n\n%s\n", rule, title, name, rule, text)
}

func render(root string) (string, []string, error) {
	ts, err := targets(filepath.Join(root, ".goreleaser.yaml"))
	if err != nil {
		return "", nil, err
	}
	mods, err := linked(root, ts)
	if err != nil {
		return "", nil, err
	}
	var b strings.Builder
	b.WriteString("Third-party notices for opskit\n\n")
	b.WriteString("opskit is released under the MIT licence (see LICENSE). The release binaries also\n")
	b.WriteString("contain the Go standard library and the modules below, each under its own terms.\n")
	b.WriteString("This file is generated by `go run ./internal/noticegen -o THIRD_PARTY_NOTICES`\n")
	b.WriteString("from the build targets in .goreleaser.yaml; do not edit it by hand. Where a copyright\n")
	b.WriteString("line names an author address, the generator appends a repository hygiene tag in\n")
	b.WriteString("square brackets; the tag is not part of the licence text.\n\n")
	var titles []string
	// The Go toolchain's LICENSE and PATENTS are the files golang.org/x/sys ships, word for word. Reading
	// them from that pinned, always linked module works wherever a package manager put GOROOT's copy.
	std := "Module: " + goStdName
	titles = append(titles, std)
	i := slices.IndexFunc(mods, func(m module) bool { return m.Path == "golang.org/x/sys" })
	if i < 0 {
		return "", nil, errors.New("golang.org/x/sys, the source of the Go licence text, is no longer linked")
	}
	names, texts, err := noticeFiles(mods[i].Dir)
	if err != nil {
		return "", nil, err
	}
	for _, n := range names {
		section(&b, std, n, texts[n])
	}
	for _, m := range mods {
		title := fmt.Sprintf("Module: %s %s", m.Path, m.Version)
		titles = append(titles, title)
		names, texts, err := noticeFiles(m.Dir)
		if err != nil {
			return "", nil, err
		}
		if len(names) == 0 {
			return "", nil, fmt.Errorf("%s ships no licence file", m.Path)
		}
		for _, n := range names {
			section(&b, title, n, texts[n])
		}
	}
	return b.String(), titles, nil
}

func main() {
	out := flag.String("o", "", "write to this file instead of standard output")
	flag.Parse()
	text, _, err := render(".")
	if err != nil {
		fmt.Fprintln(os.Stderr, "noticegen:", err)
		os.Exit(1)
	}
	if *out == "" {
		fmt.Print(text)
		return
	}
	if err := os.WriteFile(*out, []byte(text), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "noticegen:", err)
		os.Exit(1)
	}
}
