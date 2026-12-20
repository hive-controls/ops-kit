//go:build !unix

package approvals

// openNonBlock is 0 where the system has no FIFO a plain open could block on.
const openNonBlock = 0
