package krb

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Severity ranks a finding.
type Severity string

const (
	High   Severity = "high"
	Medium Severity = "medium"
	Low    Severity = "low"
)

// Finding is one problem with the file.
type Finding struct {
	Severity Severity `json:"severity"`
	Section  string   `json:"section"`
	Key      string   `json:"key,omitempty"`
	Message  string   `json:"message"`
	Advice   string   `json:"advice,omitempty"`
}

// weakEnctypes are the ones a modern KDC should not be offering. RC4 is
// deprecated and DES is broken; both still appear in copied configs.
var weakEnctypes = map[string]string{
	"rc4-hmac":         "RC4 is deprecated and disabled by default in current KDC and client libraries",
	"rc4-hmac-exp":     "RC4 is deprecated",
	"des-cbc-crc":      "single DES is broken",
	"des-cbc-md5":      "single DES is broken",
	"des3-cbc-sha1":    "triple DES is on its way out and is disabled by default in current releases",
	"arcfour-hmac":     "RC4 is deprecated",
	"arcfour-hmac-md5": "RC4 is deprecated",
	"des-cbc-md4":      "single DES is broken",
}

// Lint checks a parsed config and returns the findings, worst first.
func Lint(c *Config) []Finding {
	var out []Finding
	add := func(s Severity, section, key, msg, advice string) {
		out = append(out, Finding{Severity: s, Section: section, Key: key, Message: msg, Advice: advice})
	}

	if c.Section("libdefaults") == nil {
		add(High, "libdefaults", "", "there is no [libdefaults] section", "every client reads its defaults from there; without it the realm has to be given on every command line")
	}

	if realm, ok := c.Get("libdefaults", "default_realm"); !ok {
		add(High, "libdefaults", "default_realm", "no default_realm is set", "add default_realm = YOUR.REALM, or every command needs -R")
	} else if realm == "" {
		add(High, "libdefaults", "default_realm", "default_realm is empty", "set it to the realm the KDC serves")
	} else if realm != strings.ToUpper(realm) {
		// Active Directory does not care, MIT and Heimdal do, so this is a
		// warning rather than an error.
		add(Low, "libdefaults", "default_realm",
			fmt.Sprintf("default_realm is %q, which is not upper case", realm),
			"AD matches realms case-insensitively, MIT and Heimdal compare exactly; use the case the KDC publishes")
	}

	for _, key := range []string{"default_tgs_enctypes", "default_tkt_enctypes", "permitted_enctypes"} {
		if value, ok := c.Get("libdefaults", key); ok {
			for _, enc := range splitList(value) {
				if why, weak := weakEnctypes[strings.ToLower(enc)]; weak {
					add(High, "libdefaults", key, fmt.Sprintf("%s offers %s: %s", key, enc, why),
						"remove it and keep aes256-cts-hmac-sha1-96 and aes128-cts-hmac-sha1-96")
				}
			}
		}
	}

	lifetime, lifetimeOK := durationTag(c, "libdefaults", "ticket_lifetime")
	renew, renewOK := durationTag(c, "libdefaults", "renew_lifetime")
	if lifetimeOK && renewOK && renew > 0 && renew < lifetime {
		add(Medium, "libdefaults", "renew_lifetime",
			fmt.Sprintf("renew_lifetime (%s) is shorter than ticket_lifetime (%s)", renew, lifetime),
			"a ticket cannot be renewed for longer than its own lifetime, so the renew window is dead")
	}
	if lifetimeOK && lifetime > 24*time.Hour {
		add(Low, "libdefaults", "ticket_lifetime",
			fmt.Sprintf("ticket_lifetime is %s, which is longer than a day", lifetime),
			"long-lived tickets widen the window for a stolen credential to be reused")
	}

	if v, ok := c.Get("libdefaults", "rdns"); !ok {
		add(Low, "libdefaults", "rdns", "rdns is not set", "set rdns = false so a reverse lookup cannot influence which realm a host belongs to")
	} else if strings.EqualFold(v, "true") {
		add(Medium, "libdefaults", "rdns", "rdns = true lets DNS decide the realm", "set rdns = false; an attacker who controls reverse DNS should not be able to choose your realm")
	}

	if v, ok := c.Get("libdefaults", "dns_lookup_kdc"); ok && strings.EqualFold(v, "true") {
		if c.Section("realms") == nil {
			add(Medium, "libdefaults", "dns_lookup_kdc", "dns_lookup_kdc is on but no realm is configured", "either list the realm and its KDCs under [realms] or turn this off, otherwise discovery depends entirely on SRV records")
		}
	}

	realms := c.Section("realms")
	if realms != nil {
		if len(realms.SubOrder) == 0 {
			add(High, "realms", "", "[realms] has no realm blocks", "each realm needs its own block with at least one kdc")
		}
		for _, name := range realms.SubOrder {
			values := realms.Subsections[name]
			if _, ok := values["kdc"]; !ok {
				// An admin_server alone is not enough: it serves password changes
				// over kpasswd, not tickets, so no client can authenticate.
				if _, hasAdmin := values["admin_server"]; hasAdmin {
					add(High, "realms", name,
						fmt.Sprintf("realm %s has an admin_server but no kdc", name),
						"add kdc = host:88; the admin server does not issue tickets")
				} else {
					add(High, "realms", name, fmt.Sprintf("realm %s has neither kdc nor admin_server", name),
						"add kdc = host:88 so clients know where to ask")
				}
			}
			if name != strings.ToUpper(name) {
				add(Low, "realms", name, fmt.Sprintf("realm %s is not upper case", name), "use the case the KDC publishes; MIT and Heimdal compare exactly")
			}
			if kdc, ok := values["kdc"]; ok {
				for _, host := range splitList(kdc) {
					if !strings.Contains(host, ":") {
						add(Low, "realms", name, fmt.Sprintf("kdc %s has no port", host), "add :88 so the default port is not assumed")
					}
				}
			}
		}
	}

	if dr := c.Section("domain_realm"); dr != nil {
		for _, host := range dr.Order {
			if strings.HasPrefix(host, ".") {
				continue
			}
			if strings.Contains(host, "*") {
				add(Low, "domain_realm", host, "domain_realm uses a wildcard", "the mapping is a suffix match already; a wildcard entry does not do what it looks like it does")
			}
		}
	}

	if c.Section("logging") == nil {
		add(Low, "logging", "", "there is no [logging] section", "set default = FILE:/var/log/krb5libs.log so client errors are findable")
	}

	sort.SliceStable(out, func(i, j int) bool { return rank(out[i].Severity) > rank(out[j].Severity) })
	return out
}

func rank(s Severity) int {
	switch s {
	case High:
		return 3
	case Medium:
		return 2
	default:
		return 1
	}
}

// durationTag reads a tag whose value is a number of minutes, optionally with
// a suffix: 10h, 7d, 30m.
func durationTag(c *Config, section, key string) (time.Duration, bool) {
	raw, ok := c.Get(section, key)
	if !ok || raw == "" {
		return 0, false
	}
	value := strings.TrimSpace(raw)
	unit := time.Minute
	switch {
	case strings.HasSuffix(value, "h"):
		unit, value = time.Hour, strings.TrimSuffix(value, "h")
	case strings.HasSuffix(value, "d"):
		unit, value = 24*time.Hour, strings.TrimSuffix(value, "d")
	case strings.HasSuffix(value, "m"):
		unit, value = time.Minute, strings.TrimSuffix(value, "m")
	case strings.HasSuffix(value, "s"):
		unit, value = time.Second, strings.TrimSuffix(value, "s")
	}
	n, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil {
		return 0, false
	}
	return time.Duration(n) * unit, true
}

func splitList(value string) []string {
	fields := strings.Fields(strings.ReplaceAll(value, ",", " "))
	return fields
}
