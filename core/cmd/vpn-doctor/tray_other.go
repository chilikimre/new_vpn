//go:build !windows

package main

func installShutdownHook(_ func()) {}

func startSystemTray(_ string, _, _, _ func()) func() {
	return func() {}
}
