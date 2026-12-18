//go:build !linux

package checks

var containerBridge = func(string) bool { return false }
