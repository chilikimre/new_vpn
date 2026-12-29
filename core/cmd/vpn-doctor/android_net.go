package main

import (
	"context"
	"net"
	"os"
	"runtime"
	"strings"
	"time"
)

// init configures a fallback Go DNS resolver when /etc/resolv.conf is absent
// (which is the case for CGO_ENABLED=0 Linux binaries running on Android).
func init() {
	if runtime.GOOS != "linux" {
		return
	}
	_, err := os.Stat("/etc/resolv.conf")
	if err == nil && os.Getenv("NEWVPN_ANDROID") != "1" {
		return
	}

	var servers []string
	if raw := strings.TrimSpace(os.Getenv("NEWVPN_DNS")); raw != "" {
		for _, item := range strings.Split(raw, ",") {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			if _, _, splitErr := net.SplitHostPort(item); splitErr != nil {
				item = net.JoinHostPort(item, "53")
			}
			servers = append(servers, item)
		}
	}
	servers = append(servers, "77.88.8.8:53", "8.8.8.8:53", "1.1.1.1:53")

	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: 3 * time.Second}
			var lastErr error
			for _, srv := range servers {
				conn, dialErr := d.DialContext(ctx, network, srv)
				if dialErr == nil {
					return conn, nil
				}
				lastErr = dialErr
			}
			return nil, lastErr
		},
	}
}
