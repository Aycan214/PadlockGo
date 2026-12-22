//go:build !windows

package tlswire

func isReset(error) bool { return false }
