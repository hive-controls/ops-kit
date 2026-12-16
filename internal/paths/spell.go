package paths

import (
	"strings"
)

// Reason says why a path is not understood. The zero value, ReasonNone, means the path was resolved.
type Reason uint8

const (
	// ReasonNone: the path was resolved.
	ReasonNone Reason = iota
	// ReasonSyntax: the text is not a path the resolver can read: empty, a NUL byte, a relative path with no
	// working directory, a variable or "~" it was not given a value for, a drive-relative Windows path.
	ReasonSyntax
	// ReasonName: a Windows name rule is not met: a component that is only dots and spaces, a ':' other than the
	// drive's (an alternate data stream), a device or volume-GUID prefix, an 8.3 name that cannot be expanded.
	ReasonName
	// ReasonNetwork: the path, or the target of a link on it, is on another machine or on a mount that may be:
	// a UNC or //host path, a Windows drive whose type is remote, a Unix path under a network or FUSE mount.
	ReasonNetwork
	// ReasonBudget: the lookup cap or the link-hop cap was reached.
	ReasonBudget
	// ReasonDeadline: the deadline passed before the lookups finished.
	ReasonDeadline
	// ReasonLookup: a link could not be read, so where it leads is unknown.
	ReasonLookup
)

func (r Reason) String() string {
	switch r {
	case ReasonNone:
		return "resolved"
	case ReasonSyntax:
		return "syntax"
	case ReasonName:
		return "name-rule"
	case ReasonNetwork:
		return "network"
	case ReasonBudget:
		return "budget"
	case ReasonDeadline:
		return "deadline"
	case ReasonLookup:
		return "lookup"
	}
	return "unknown"
}

// problem is a spelling failure: the reason a path is not understood and a short detail for the caller's message.
type problem struct {
	reason Reason
	detail string
}

// spelled is a path split into its volume and components, read without touching the disk.
type spelled struct {
	vol      string   // "" for Unix and for a rooted or relative path with no drive; "c:" for a drive; "//host" for UNC
	rooted   bool     // starts at the root of its volume
	verbatim bool     // came as \\?\ or \\.\: Win32 does no trailing dot or space stripping on it
	network  bool     // names a file on another machine: UNC on Windows, a leading // elsewhere
	comps    []string // no "" and no "."; ".." kept, because a link can change what it names
}

func isLetter(b byte) bool { return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' }

func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

// msysDrive reads the Git Bash (/c/...), Cygwin (/cygdrive/c/...) and WSL (/mnt/c/...) drive forms of s, a
// slash-separated path starting with "/". It returns the drive letter and the rest of the path.
func msysDrive(s string) (letter byte, rest string, ok bool) {
	t := s
	switch {
	case hasPrefixFold(t, "/cygdrive/"):
		t = t[len("/cygdrive"):]
	case hasPrefixFold(t, "/mnt/"):
		t = t[len("/mnt"):]
	}
	if len(t) >= 2 && t[0] == '/' && isLetter(t[1]) && (len(t) == 2 || t[2] == '/') {
		return t[1], t[2:], true
	}
	return 0, "", false
}

// spellRaw reads p as a path of the system goos names, without touching the disk and without applying the Windows
// name rules (normalizeComps does). Windows spellings: backslashes are separators; \\?\ and \\.\ prefixes are
// read; the MSYS (/c/..., /cygdrive/c/..., //c/...) and WSL (/mnt/c/...) drive forms read as c:/...; \\host\share
// and \\?\UNC\host\share are network paths. Elsewhere only the slash separates, and a leading // marks a path the
// resolver will not look up (see Canonicalizer).
func spellRaw(p, goos string) (spelled, *problem) {
	var sp spelled
	if p == "" {
		return sp, &problem{ReasonSyntax, "empty path"}
	}
	if strings.IndexByte(p, 0) >= 0 {
		return sp, &problem{ReasonSyntax, "NUL byte in path"}
	}
	s := p
	if goos == "windows" {
		s = strings.ReplaceAll(s, `\`, "/")
		if hasPrefixFold(s, "//?/") || hasPrefixFold(s, "//./") || strings.HasPrefix(s, "/??/") {
			sp.verbatim = true
			s = s[4:]
			switch {
			case hasPrefixFold(s, "unc/"):
				s = "//" + s[4:]
				sp.verbatim = false
			case len(s) >= 2 && isLetter(s[0]) && s[1] == ':' && (len(s) == 2 || s[2] == '/'):
				sp.vol, sp.rooted, s = s[:2], true, s[2:]
			default:
				return sp, &problem{ReasonName, "device or volume-GUID path is not understood"}
			}
		}
		if sp.vol == "" {
			switch {
			case strings.HasPrefix(s, "//"):
				if strings.HasPrefix(s, "///") {
					return sp, &problem{ReasonName, "three or more leading slashes"}
				}
				host, tail, _ := strings.Cut(s[2:], "/")
				if host == "" {
					return sp, &problem{ReasonName, "empty host in \\\\ path"}
				}
				if len(host) == 1 && isLetter(host[0]) {
					sp.vol, sp.rooted, s = host+":", true, "/"+tail
				} else {
					sp.vol, sp.rooted, sp.network, s = "//"+host, true, true, "/"+tail
				}
			case len(s) >= 2 && isLetter(s[0]) && s[1] == ':':
				if len(s) > 2 && s[2] != '/' {
					return sp, &problem{ReasonSyntax, "drive-relative path"}
				}
				sp.vol, sp.rooted, s = s[:2], true, s[2:]
			case strings.HasPrefix(s, "/"):
				if l, rest, ok := msysDrive(s); ok {
					sp.vol, sp.rooted, s = string(l)+":", true, rest
				} else {
					sp.rooted = true
				}
			}
		}
	} else if strings.HasPrefix(s, "/") {
		sp.rooted = true
		if strings.HasPrefix(s, "//") && !strings.HasPrefix(s, "///") && strings.Trim(s, "/") != "" {
			sp.network = true
		}
	}
	for _, c := range strings.Split(s, "/") {
		if c != "" && c != "." {
			sp.comps = append(sp.comps, c)
		}
	}
	return sp, nil
}

// normalizeComps applies the Windows name rules to every component but "..": it strips "::$DATA", then trailing
// dots and spaces (not under \\?\, where Win32 leaves names alone); a component empty after that, or holding any
// other ':', is not understood.
func normalizeComps(sp *spelled) *problem {
	for i, c := range sp.comps {
		if c == ".." {
			continue
		}
		if len(c) > len("::$DATA") && strings.EqualFold(c[len(c)-len("::$DATA"):], "::$DATA") {
			c = c[:len(c)-len("::$DATA")]
		}
		if !sp.verbatim {
			c = strings.TrimRight(c, ". ")
		}
		switch {
		case c == "":
			return &problem{ReasonName, "component is only dots and spaces"}
		case strings.ContainsRune(c, ':'):
			return &problem{ReasonName, "':' in a name (an alternate data stream) is not understood"}
		}
		sp.comps[i] = c
	}
	return nil
}

// isShortName reports whether a Windows component looks like an 8.3 short name: it holds '~' and a digit right
// after it. Only a lookup on the volume can say what it names.
func isShortName(c string) bool {
	for i := 0; i+1 < len(c); i++ {
		if c[i] == '~' && c[i+1] >= '0' && c[i+1] <= '9' {
			return true
		}
	}
	return false
}

// join writes sp as comparable text: forward slashes, a drive root as "c:", UNC as "//host/share", components
// as they are. It does not change case.
func (sp spelled) join() string {
	body := strings.Join(sp.comps, "/")
	switch {
	case sp.vol != "" && body == "":
		return sp.vol
	case sp.vol != "":
		return sp.vol + "/" + body
	case sp.rooted:
		return "/" + body
	case body == "":
		return "."
	}
	return body
}

func foldsCase(goos string) bool { return goos == "windows" || goos == "darwin" }
