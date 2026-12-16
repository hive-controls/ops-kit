//go:build darwin

package paths

import "syscall"

// mntNowait is MNT_NOWAIT: getfsstat returns the cached file-system list and does not ask any mount.
const mntNowait = 2

func nativeFS() fsOps {
	return fsOps{lstat: nativeLstat, readlink: nativeReadlink, mounts: darwinMounts}
}

func darwinMounts() ([]mountEntry, error) {
	n, err := syscall.Getfsstat(nil, mntNowait)
	if err != nil {
		return nil, err
	}
	buf := make([]syscall.Statfs_t, n+8)
	n, err = syscall.Getfsstat(buf, mntNowait)
	if err != nil {
		return nil, err
	}
	var out []mountEntry
	for i := 0; i < n && i < len(buf); i++ {
		t := cString(buf[i].Fstypename[:])
		if isNetworkFS(t) {
			out = append(out, mountEntry{point: cString(buf[i].Mntonname[:]), fs: t})
		}
	}
	return out, nil
}

func cString(b []int8) string {
	out := make([]byte, 0, len(b))
	for _, c := range b {
		if c == 0 {
			break
		}
		out = append(out, byte(c))
	}
	return string(out)
}
