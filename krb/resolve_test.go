package krb

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func withLookup(t *testing.T, fn func(ctx context.Context, host string) ([]string, error)) {
	t.Helper()
	old := lookupHost
	lookupHost = fn
	t.Cleanup(func() { lookupHost = old })
}

func TestResolveReportsEachHost(t *testing.T) {
	withLookup(t, func(ctx context.Context, host string) ([]string, error) {
		if host == "kdc.corp.example.com" {
			return []string{"10.0.0.10"}, nil
		}
		return nil, errors.New("no such host")
	})
	c, err := Parse(strings.NewReader(`[realms]
 CORP.EXAMPLE.COM = {
  kdc = kdc.corp.example.com:88
  admin_server = typo.invalid:749
 }
`))
	if err != nil {
		t.Fatal(err)
	}
	targets := Resolve(c, time.Second)
	if len(targets) != 2 {
		t.Fatalf("targets = %+v", targets)
	}
	if targets[0].Address != "10.0.0.10" || targets[0].Port != "88" {
		t.Errorf("first = %+v", targets[0])
	}
	if targets[1].Error == "" {
		t.Errorf("second should have failed: %+v", targets[1])
	}
}

func TestResolveHandlesSeveralKdcsOnOneLine(t *testing.T) {
	withLookup(t, func(ctx context.Context, host string) ([]string, error) {
		return []string{"10.0.0." + host[:1]}, nil
	})
	c, err := Parse(strings.NewReader(`[realms]
 R = {
  kdc = 1.kdc.example.com:88 2.kdc.example.com:88
 }
`))
	if err != nil {
		t.Fatal(err)
	}
	if got := len(Resolve(c, time.Second)); got != 2 {
		t.Errorf("targets = %d, want 2", got)
	}
}

func TestResolveWithoutRealmsIsEmpty(t *testing.T) {
	c, err := Parse(strings.NewReader("[libdefaults]\n default_realm = R\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := Resolve(c, time.Second); len(got) != 0 {
		t.Errorf("targets = %+v", got)
	}
}
