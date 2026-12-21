//go:build !unix && !windows

package approvals

import (
	"errors"
	"os"
)

const openNoFollow = 0

// linkCount cannot be read on this system, so the audit log is never appended to here.
func linkCount(*os.File) (uint64, error) {
	return 0, errors.New("the file's link count cannot be read on this system")
}
