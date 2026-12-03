//go:build !unix

package congestion

const budgetSocketSupported = false

func isStaleBudgetSocket(error) bool { return false }
