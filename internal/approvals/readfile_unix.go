//go:build unix

package approvals

import "syscall"

// openNonBlock keeps opening a FIFO from blocking until a writer comes; a regular file ignores it.
const openNonBlock = syscall.O_NONBLOCK
