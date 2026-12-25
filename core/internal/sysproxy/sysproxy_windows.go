//go:build windows

package sysproxy

import (
	"fmt"
	"os/exec"
	"strings"
	"syscall"
)

const (
	internetSettingsKey          = `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`
	internetOptionSettingsChange = 39
	internetOptionRefresh        = 37
)

var (
	wininetDLL         = syscall.NewLazyDLL("wininet.dll")
	internetSetOptionW = wininetDLL.NewProc("InternetSetOptionW")
)

// Supported reports whether automatic OS system proxy switching is available.
func Supported() bool {
	return true
}

// Enable configures the Windows per-user system proxy (no admin privileges required).
func Enable(proxyAddr string, bypassRU bool) error {
	bypass := []string{
		"localhost", "127.*", "10.*", "172.16.*", "172.17.*", "172.18.*",
		"172.19.*", "172.20.*", "172.21.*", "172.22.*", "172.23.*", "172.24.*",
		"172.25.*", "172.26.*", "172.27.*", "172.28.*", "172.29.*", "172.30.*",
		"172.31.*", "192.168.*", "<local>",
	}
	if bypassRU {
		bypass = append(bypass, "*.ru", "*.xn--p1ai", "*.su")
	}

	if err := regAdd("ProxyServer", "REG_SZ", proxyAddr); err != nil {
		return err
	}
	if err := regAdd("ProxyOverride", "REG_SZ", strings.Join(bypass, ";")); err != nil {
		return err
	}
	if err := regAdd("ProxyEnable", "REG_DWORD", "1"); err != nil {
		return err
	}
	notifySystem()
	return nil
}

// Disable turns off the Windows per-user system proxy.
func Disable() error {
	if err := regAdd("ProxyEnable", "REG_DWORD", "0"); err != nil {
		return err
	}
	notifySystem()
	return nil
}

func regAdd(name, regType, value string) error {
	cmd := exec.Command("reg", "add", internetSettingsKey, "/v", name, "/t", regType, "/d", value, "/f")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: 0x08000000,
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("reg add %s: %w (%s)", name, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func notifySystem() {
	_, _, _ = internetSetOptionW.Call(0, internetOptionSettingsChange, 0, 0)
	_, _, _ = internetSetOptionW.Call(0, internetOptionRefresh, 0, 0)
}
