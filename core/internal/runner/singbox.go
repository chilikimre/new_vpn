package runner

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"new-vpn/core/internal/secret"
)

// FindSingBox locates the sing-box executable next to the current binary, via SING_BOX_BIN, PATH, or ~/.local/bin.
func FindSingBox() (string, error) {
	if envBin := strings.TrimSpace(os.Getenv("SING_BOX_BIN")); envBin != "" {
		if _, err := os.Stat(envBin); err == nil {
			return envBin, nil
		}
	}
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		for _, name := range []string{"sing-box.exe", "sing-box"} {
			candidate := filepath.Join(dir, name)
			if _, err := os.Stat(candidate); err == nil {
				return candidate, nil
			}
		}
	}
	for _, name := range []string{"sing-box", "sing-box.exe"} {
		if p, err := exec.LookPath(name); err == nil {
			return p, nil
		}
	}
	if home, err := os.UserHomeDir(); err == nil {
		for _, name := range []string{"sing-box", "sing-box.exe"} {
			candidate := filepath.Join(home, ".local", "bin", name)
			if _, err := os.Stat(candidate); err == nil {
				return candidate, nil
			}
		}
	}
	return "", fmt.Errorf("sing-box binary not found (place sing-box.exe next to vpn-doctor.exe or set SING_BOX_BIN)")
}

// CheckConfig validates a sing-box JSON configuration using `sing-box check`.
func CheckConfig(ctx context.Context, cfgJSON []byte) error {
	bin, err := FindSingBox()
	if err != nil {
		return err
	}
	f, err := os.CreateTemp("", "vpn-doctor-check-*.json")
	if err != nil {
		return err
	}
	path := f.Name()
	defer os.Remove(path)

	if _, err := f.Write(cfgJSON); err != nil {
		_ = f.Close()
		return err
	}
	_ = f.Close()

	cmd := exec.CommandContext(ctx, bin, "check", "-c", path)
	hideWindow(cmd)
	out, err := cmd.CombinedOutput()
	if err != nil {
		// The config may embed the local proxy password; never surface it to the UI.
		msg := secret.Redact(strings.TrimSpace(string(out)))
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("sing-box check failed: %s", msg)
	}
	return nil
}

// safeBuffer is a goroutine-safe bytes.Buffer for capturing sing-box stderr/stdout.
type safeBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *safeBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *safeBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

// Instance represents a running sing-box subprocess.
type Instance struct {
	cmd     *exec.Cmd
	cfgPath string
	port    int
	stderr  safeBuffer
	done    chan struct{}
	exitErr error
	once    sync.Once
}

// Start launches sing-box with the given config JSON and waits until 127.0.0.1:<port> accepts TCP connections.
func Start(ctx context.Context, cfgJSON []byte, port int, startupTimeout time.Duration) (*Instance, error) {
	bin, err := FindSingBox()
	if err != nil {
		return nil, err
	}
	if startupTimeout <= 0 {
		startupTimeout = 4 * time.Second
	}

	f, err := os.CreateTemp("", "vpn-doctor-sb-*.json")
	if err != nil {
		return nil, fmt.Errorf("create temp config: %w", err)
	}
	cfgPath := f.Name()
	if _, err := f.Write(cfgJSON); err != nil {
		_ = f.Close()
		_ = os.Remove(cfgPath)
		return nil, fmt.Errorf("write temp config: %w", err)
	}
	_ = f.Close()

	cmd := exec.Command(bin, "run", "-c", cfgPath)
	hideWindow(cmd)
	inst := &Instance{
		cmd:     cmd,
		cfgPath: cfgPath,
		port:    port,
		done:    make(chan struct{}),
	}
	cmd.Stderr = &inst.stderr
	cmd.Stdout = &inst.stderr

	if err := cmd.Start(); err != nil {
		_ = os.Remove(cfgPath)
		return nil, fmt.Errorf("start sing-box: %w", err)
	}

	go func() {
		inst.exitErr = cmd.Wait()
		close(inst.done)
	}()

	// Wait until the local proxy port is ready or process exits.
	deadline := time.Now().Add(startupTimeout)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	for time.Now().Before(deadline) {
		select {
		case <-inst.done:
			_ = os.Remove(cfgPath)
			msg := secret.Redact(strings.TrimSpace(inst.stderr.String()))
			if msg == "" && inst.exitErr != nil {
				msg = inst.exitErr.Error()
			}
			return nil, fmt.Errorf("sing-box exited early: %s", msg)
		case <-ctx.Done():
			_ = inst.Stop()
			return nil, ctx.Err()
		default:
		}

		conn, err := net.DialTimeout("tcp", addr, 150*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return inst, nil
		}
		time.Sleep(60 * time.Millisecond)
	}

	_ = inst.Stop()
	return nil, fmt.Errorf("sing-box did not open port %d within %s (%s)", port, startupTimeout,
		secret.Redact(strings.TrimSpace(inst.stderr.String())))
}

// Port returns the local proxy port sing-box is listening on.
func (i *Instance) Port() int {
	return i.port
}

// Logs returns captured stdout/stderr from the sing-box process.
func (i *Instance) Logs() string {
	return strings.TrimSpace(i.stderr.String())
}

// Done returns a channel that is closed when sing-box exits.
func (i *Instance) Done() <-chan struct{} {
	return i.done
}

// Wait blocks until the sing-box process exits and returns its exit error.
func (i *Instance) Wait() error {
	<-i.done
	return i.exitErr
}

// Stop terminates the sing-box process and removes its temporary config file.
func (i *Instance) Stop() error {
	var stopErr error
	i.once.Do(func() {
		if i.cmd != nil && i.cmd.Process != nil {
			_ = i.cmd.Process.Kill()
		}
		select {
		case <-i.done:
		case <-time.After(1 * time.Second):
		}
		if i.cfgPath != "" {
			_ = os.Remove(i.cfgPath)
		}
	})
	return stopErr
}

// FreePort asks the OS for an unused local TCP port.
func FreePort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port, nil
}

// FreePorts reserves N distinct local TCP ports and releases them right before returning.
// Holding all listeners open until all ports are allocated prevents duplicate port assignments.
func FreePorts(count int) ([]int, error) {
	if count <= 0 {
		return nil, nil
	}
	listeners := make([]net.Listener, 0, count)
	ports := make([]int, 0, count)
	defer func() {
		for _, ln := range listeners {
			_ = ln.Close()
		}
	}()
	for i := 0; i < count; i++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		listeners = append(listeners, ln)
		ports = append(ports, ln.Addr().(*net.TCPAddr).Port)
	}
	return ports, nil
}
