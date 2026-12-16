//go:build linux

package paths

import "os"

func nativeFS() fsOps {
	return fsOps{
		lstat:    nativeLstat,
		readlink: nativeReadlink,
		mounts: func() ([]mountEntry, error) {
			data, err := os.ReadFile("/proc/self/mountinfo")
			if err != nil {
				return nil, err
			}
			return parseMountinfo(data), nil
		},
	}
}
