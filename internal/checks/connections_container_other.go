//go:build !linux

package checks

var containerBridge = func(uint32, string) bool { return false }
