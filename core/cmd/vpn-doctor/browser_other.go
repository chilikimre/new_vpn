//go:build !windows

package main

import "os/exec"

func openUIWindow(url string) {
	_ = exec.Command("xdg-open", url).Start()
}
