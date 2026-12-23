//go:build !windows

package sysproxy

// Supported reports whether automatic OS system proxy switching is available.
func Supported() bool {
	return false
}

// Enable is a no-op on non-Windows systems.
func Enable(_ string, _ bool) error {
	return nil
}

// Disable is a no-op on non-Windows systems.
func Disable() error {
	return nil
}
