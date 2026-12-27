//go:build !linux

package checks

func readIPv6OnlyListeners() map[string]bool { return nil }
