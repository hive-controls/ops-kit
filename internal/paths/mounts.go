package paths

import (
	"bytes"
	"strings"
)

// mountEntry is a mount point whose file system may be on another machine or served by a user-space program, so a
// lookup under it can block or reach the network. Mount points are absolute, with forward slashes.
type mountEntry struct {
	point string
	fs    string
}

// isNetworkFS reports whether a file system type is one where a lookup can wait on another host or on a process
// that may never answer, so nothing under it is looked up. The rule: refuse only there. A network file system
// (nfs, smb/cifs, afs, ceph, 9p, ...), a user-space one (every fuse*, which may be a hung process), and autofs
// (a lookup triggers a mount) are refused; overlayfs, bind mounts, tmpfs, firmlinks and every disk file system
// are local and are looked up. A network or FUSE mount at "/" refuses every path. No list of exceptions is kept
// (an encrypted FUSE home is refused like any other); one case is read from the mount's options, see isLocalDrvfs.
func isNetworkFS(fsType string) bool {
	t := strings.ToLower(fsType)
	if strings.HasPrefix(t, "fuse") || strings.HasPrefix(t, "nfs") || strings.HasPrefix(t, "smb") ||
		strings.HasPrefix(t, "cifs") || strings.HasPrefix(t, "afs") || strings.HasPrefix(t, "ceph") {
		return true
	}
	switch t {
	case "9p", "ncpfs", "ncp", "autofs", "afpfs", "webdav", "davfs", "davfs2", "glusterfs", "lustre", "gfs", "gfs2",
		"ocfs2", "beegfs", "panfs", "sshfs", "macfuse", "osxfuse", "fusefs", "virtiofs", "vboxsf", "vmhgfs", "acfs",
		"lofs", "prl_fs":
		return true
	}
	return false
}

// isLocalDrvfs reports whether the super-block options of a 9p mount are WSL's view of a Windows drive: they carry
// aname=drvfs and a path= that starts with a drive letter and ':' (WSL's /mnt/c is "aname=drvfs;path=C:\;..."). The
// server is the Windows host's own file system, which answers like a local disk. A UNC path=, another aname (WSL's
// /usr/lib/wsl/drivers is aname=drivers) or anything unclear stays a network mount.
func isLocalDrvfs(superOptions string) bool {
	aname, drive := false, false
	for _, o := range strings.FieldsFunc(unescapeMountField(superOptions), func(r rune) bool { return r == ',' || r == ';' }) {
		switch {
		case o == "aname=drvfs":
			aname = true
		case strings.HasPrefix(o, "path="):
			v := o[len("path="):]
			drive = len(v) >= 2 && isLetter(v[0]) && v[1] == ':' && (len(v) == 2 || v[2] == '\\' || v[2] == '/')
		}
	}
	return aname && drive
}

// parseMountinfo reads the network and FUSE mount points out of a Linux /proc/self/mountinfo.
//
//	36 35 98:0 /mnt1 /mnt2 rw,noatime master:1 - ext3 /dev/root rw
//
// holds the mount point as field 5 (octal-escaped) and, after the "-" separator, the file system type.
func parseMountinfo(data []byte) []mountEntry {
	var out []mountEntry
	for _, line := range bytes.Split(data, []byte{'\n'}) {
		f := strings.Fields(string(line))
		if len(f) < 7 {
			continue
		}
		sep := -1
		for i := 6; i < len(f); i++ {
			if f[i] == "-" {
				sep = i
				break
			}
		}
		if sep < 0 || sep+1 >= len(f) || !isNetworkFS(f[sep+1]) {
			continue
		}
		// after the type come the source and the super-block options
		if f[sep+1] == "9p" && sep+3 < len(f) && isLocalDrvfs(f[sep+3]) {
			continue
		}
		out = append(out, mountEntry{point: unescapeMountField(f[4]), fs: f[sep+1]})
	}
	return out
}

// unescapeMountField decodes the \040-style octal escapes of mountinfo fields (space, tab, newline, backslash).
func unescapeMountField(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+4 <= len(s) {
			if v, ok := octal3(s[i+1 : i+4]); ok {
				b.WriteByte(v)
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func octal3(s string) (byte, bool) {
	if len(s) != 3 {
		return 0, false
	}
	var v int
	for i := 0; i < 3; i++ {
		if s[i] < '0' || s[i] > '7' {
			return 0, false
		}
		v = v*8 + int(s[i]-'0')
	}
	if v > 255 {
		return 0, false
	}
	return byte(v), true
}

// underMount reports whether the absolute slash path p is a mount point in mounts or lies under one. When fold is
// set (macOS, whose file systems ignore case by default) names are compared without regard to case.
func underMount(p string, mounts []mountEntry, fold bool) (mountEntry, bool) {
	if fold {
		p = strings.ToLower(p)
	}
	for _, m := range mounts {
		mp := strings.TrimRight(m.point, "/")
		if fold {
			mp = strings.ToLower(mp)
		}
		if p == mp || strings.HasPrefix(p, mp+"/") {
			return m, true
		}
	}
	return mountEntry{}, false
}
