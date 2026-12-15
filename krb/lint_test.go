package krb

import (
	"os"
	"strings"
	"testing"
)

func parseFile(t *testing.T, path string) *Config {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	c, err := Parse(f)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func messages(findings []Finding) string {
	var parts []string
	for _, f := range findings {
		parts = append(parts, f.Section+" "+f.Key+" "+f.Message)
	}
	return strings.Join(parts, " | ")
}

func TestParseNestedRealms(t *testing.T) {
	c := parseFile(t, "../testdata/good.conf")
	realms := c.Section("realms")
	if realms == nil {
		t.Fatal("no realms section")
	}
	if len(realms.SubOrder) != 1 || realms.SubOrder[0] != "CORP.EXAMPLE.COM" {
		t.Fatalf("subsections = %v", realms.SubOrder)
	}
	if got := realms.Subsections["CORP.EXAMPLE.COM"]["kdc"]; got != "kdc.corp.example.com:88" {
		t.Errorf("kdc = %q", got)
	}
	if v, ok := c.Get("libdefaults", "ticket_lifetime"); !ok || v != "10h" {
		t.Errorf("ticket_lifetime = %q", v)
	}
}

func TestParseRejectsValueOutsideSection(t *testing.T) {
	if _, err := Parse(strings.NewReader("default_realm = X\n")); err == nil {
		t.Fatal("expected an error")
	}
	if _, err := Parse(strings.NewReader("[libdefaults]\nnot a pair\n")); err == nil {
		t.Fatal("expected an error for a line without =")
	}
}

func TestLintGoodConfigIsQuiet(t *testing.T) {
	c := parseFile(t, "../testdata/good.conf")
	if got := Lint(c); len(got) != 0 {
		t.Fatalf("clean config produced findings: %s", messages(got))
	}
}

func TestLintFindsTheProblemsInABrokenConfig(t *testing.T) {
	c := parseFile(t, "../testdata/broken.conf")
	findings := Lint(c)
	text := messages(findings)

	for _, want := range []string{
		"not upper case",
		"offers rc4-hmac",
		"renew_lifetime",
		"rdns",
		"an admin_server but no kdc",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing finding %q in: %s", want, text)
		}
	}
	if findings[0].Severity != High {
		t.Errorf("worst finding first, got %s", findings[0].Severity)
	}
}

func TestLintMissingDefaults(t *testing.T) {
	c, err := Parse(strings.NewReader("[logging]\n default = FILE:/tmp/x\n"))
	if err != nil {
		t.Fatal(err)
	}
	text := messages(Lint(c))
	if !strings.Contains(text, "no [libdefaults] section") {
		t.Errorf("missing libdefaults not reported: %s", text)
	}
}

func TestDurationTag(t *testing.T) {
	c, err := Parse(strings.NewReader("[libdefaults]\n ticket_lifetime = 10h\n renew_lifetime = 7d\n"))
	if err != nil {
		t.Fatal(err)
	}
	if d, ok := durationTag(c, "libdefaults", "ticket_lifetime"); !ok || d.Hours() != 10 {
		t.Errorf("ticket_lifetime = %v", d)
	}
	if d, ok := durationTag(c, "libdefaults", "renew_lifetime"); !ok || d.Hours() != 168 {
		t.Errorf("renew_lifetime = %v", d)
	}
}

func TestKdcWithoutPortIsLow(t *testing.T) {
	c, err := Parse(strings.NewReader("[libdefaults]\n default_realm = X\n rdns = false\n[realms]\n X = {\n kdc = kdc.example.com\n }\n[logging]\n default = FILE:/tmp/x\n"))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range Lint(c) {
		if strings.Contains(f.Message, "has no port") {
			found = true
			if f.Severity != Low {
				t.Errorf("severity = %s", f.Severity)
			}
		}
	}
	if !found {
		t.Error("a kdc without a port was not reported")
	}
}
