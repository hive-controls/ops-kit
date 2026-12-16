package paths

import (
	"errors"
	"io/fs"
	"strings"
	"sync"
	"time"
)

// fakeFS is an in-memory file system that records every lookup the resolver makes, so a test proves what was and
// was not looked up by counting, not by timing.
type fakeFS struct {
	mu        sync.Mutex
	win       bool
	fold      bool // case-insensitive without being Windows (macOS)
	nodes     map[string]fakeNode
	remote    map[string]bool
	mounts    []mountEntry
	mountsErr error
	block     chan struct{} // when set, lstat waits on it (a hung network share)
	delay     time.Duration // when set, lstat takes this long (a slow disk)

	lstats, readlinks, longs, drives, mountReads []string
}

type fakeNode struct {
	link string // non-empty: a symbolic link to this text
	file bool
	irr  bool // a reparse point that is not a symbolic link
}

func newFakeFS(win bool) *fakeFS {
	return &fakeFS{win: win, nodes: map[string]fakeNode{}, remote: map[string]bool{}}
}

func (f *fakeFS) key(p string) string {
	p = strings.TrimPrefix(p, "//?/")
	if f.win || f.fold {
		return strings.ToLower(p)
	}
	return p
}

// dir adds the directory p and its ancestors.
func (f *fakeFS) dir(p string) *fakeFS {
	for {
		f.nodes[f.key(p)] = fakeNode{}
		i := strings.LastIndexByte(p, '/')
		if i <= 0 || p[:i] == "" || (f.win && len(p[:i]) == 2 && p[1:i] == ":") {
			return f
		}
		p = p[:i]
	}
}

func (f *fakeFS) file(p string) *fakeFS {
	f.nodes[f.key(p)] = fakeNode{file: true}
	return f
}

func (f *fakeFS) link(p, target string) *fakeFS {
	f.nodes[f.key(p)] = fakeNode{link: target}
	return f
}

type fakeInfo struct {
	name string
	mode fs.FileMode
}

func (i fakeInfo) Name() string       { return i.name }
func (i fakeInfo) Size() int64        { return 0 }
func (i fakeInfo) Mode() fs.FileMode  { return i.mode }
func (i fakeInfo) ModTime() time.Time { return time.Time{} }
func (i fakeInfo) IsDir() bool        { return i.mode.IsDir() }
func (i fakeInfo) Sys() any           { return nil }

func (f *fakeFS) ops() fsOps {
	return fsOps{
		lstat: func(p string) (fs.FileInfo, error) {
			f.mu.Lock()
			f.lstats = append(f.lstats, p)
			block := f.block
			n, ok := f.nodes[f.key(p)]
			f.mu.Unlock()
			if block != nil {
				<-block
			}
			if f.delay > 0 {
				time.Sleep(f.delay)
			}
			if !ok {
				return nil, fs.ErrNotExist
			}
			switch {
			case n.link != "":
				return fakeInfo{p, fs.ModeSymlink}, nil
			case n.irr:
				return fakeInfo{p, fs.ModeIrregular}, nil
			case n.file:
				return fakeInfo{p, 0}, nil
			}
			return fakeInfo{p, fs.ModeDir}, nil
		},
		readlink: func(p string) (string, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.readlinks = append(f.readlinks, p)
			n, ok := f.nodes[f.key(p)]
			if !ok || n.link == "" {
				return "", errors.New("not a link")
			}
			return n.link, nil
		},
		longName: func(p string) (string, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.longs = append(f.longs, p)
			// A fake volume with one short name: PROGRA~1 is Program Files.
			if i := strings.Index(strings.ToLower(p), "progra~1"); i >= 0 {
				return p[:i] + "Program Files" + p[i+len("progra~1"):], nil
			}
			return "", fs.ErrNotExist
		},
		remoteDrive: func(d string) bool {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.drives = append(f.drives, d)
			return f.remote[d]
		},
		mounts: func() ([]mountEntry, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.mountReads = append(f.mountReads, "read")
			return f.mounts, f.mountsErr
		},
	}
}

// touched returns every path looked up (Lstat, Readlink, long-name) so far.
func (f *fakeFS) touched() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	out = append(out, f.lstats...)
	out = append(out, f.readlinks...)
	out = append(out, f.longs...)
	return out
}

// touchedUnder reports the looked-up paths that start with prefix.
func (f *fakeFS) touchedUnder(prefix string) []string {
	var out []string
	for _, p := range f.touched() {
		if strings.HasPrefix(f.key(p), f.key(prefix)) {
			out = append(out, p)
		}
	}
	return out
}

// lookupCount is the number of lookups the file system saw.
func (f *fakeFS) lookupCount() int { return len(f.touched()) }

// lookupsOf is the number of distinct lookups c has been charged.
func lookupsOf(c *Canonicalizer) int { return int(c.lookups.Load()) }
