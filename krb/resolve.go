package krb

import (
	"context"
	"net"
	"strings"
	"time"
)

// ResolveTarget is one host a config expects to exist.
type ResolveTarget struct {
	Section string `json:"section"`
	Host    string `json:"host"`
	Port    string `json:"port,omitempty"`
	Address string `json:"address,omitempty"`
	Error   string `json:"error,omitempty"`
}

// Resolve checks that every KDC and admin server named in the config resolves.
// It is separate from Lint because it needs the network and Lint does not: a
// typo in a KDC hostname is invisible in the file and obvious here.
func Resolve(c *Config, timeout time.Duration) []ResolveTarget {
	var out []ResolveTarget
	realms := c.Section("realms")
	if realms == nil {
		return out
	}
	for _, name := range realms.SubOrder {
		values := realms.Subsections[name]
		for _, key := range []string{"kdc", "admin_server"} {
			raw, ok := values[key]
			if !ok {
				continue
			}
			for _, entry := range strings.Fields(strings.ReplaceAll(raw, ",", " ")) {
				host, port := entry, ""
				if h, p, err := net.SplitHostPort(entry); err == nil {
					host, port = h, p
				}
				target := ResolveTarget{Section: name, Host: host, Port: port}
				lookupCtx, cancel := contextWithTimeout(timeout)
				addrs, err := lookupHost(lookupCtx, host)
				cancel()
				if err != nil {
					target.Error = err.Error()
				} else if len(addrs) > 0 {
					target.Address = addrs[0]
				}
				out = append(out, target)
			}
		}
	}
	return out
}

// lookupHost is a variable so the tests can answer without a network.
var lookupHost = net.DefaultResolver.LookupHost

// contextWithTimeout is a tiny wrapper so the file does not need to import
// context everywhere.
func contextWithTimeout(d time.Duration) (ctx context.Context, cancel context.CancelFunc) {
	return context.WithTimeout(context.Background(), d)
}
