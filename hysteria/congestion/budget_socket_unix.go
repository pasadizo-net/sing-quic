//go:build unix

package congestion

import (
	"errors"
	"syscall"
)

const budgetSocketSupported = true

// isStaleBudgetSocket tells if the error of a dial means that no process
// listens on the socket: there is no file, or a process that ended left it.
func isStaleBudgetSocket(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ENOENT)
}

// isBudgetSocketTaken tells if the error of a listen means that another
// process listens on the socket now.
func isBudgetSocketTaken(err error) bool {
	return errors.Is(err, syscall.EADDRINUSE)
}
