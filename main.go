// krblint reads a krb5.conf and reports what will bite.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/ahmed-diaa1/krblint/krb"
)

func main() {
	var (
		file    = flag.String("f", "/etc/krb5.conf", "krb5.conf to lint")
		jsonOut = flag.Bool("json", false, "print the findings as JSON")
		strict  = flag.Bool("strict", false, "exit non-zero on any finding, not only on high ones")
		resolve = flag.Bool("resolve", false, "also check that every kdc and admin_server hostname resolves")
		timeout = flag.Duration("timeout", 5*time.Second, "DNS timeout per host under -resolve")
	)
	flag.Usage = func() {
		out := flag.CommandLine.Output()
		fmt.Fprintf(out, "usage: krblint [-f /etc/krb5.conf]\n\n")
		fmt.Fprintf(out, "Parses a krb5.conf and reports the settings that break authentication or\n")
		fmt.Fprintf(out, "weaken it: no default realm, RC4 and DES enctypes, a renewal window that\n")
		fmt.Fprintf(out, "cannot work, rdns, realms without a KDC, and the small stuff.\n\n")
		flag.PrintDefaults()
	}
	flag.Parse()

	if *showVersion {
		fmt.Println(version)
		return
	}

	f, err := os.Open(*file)
	if err != nil {
		fmt.Fprintf(os.Stderr, "krblint: %v\n", err)
		os.Exit(2)
	}
	defer f.Close()

	cfg, err := krb.Parse(f)
	if err != nil {
		fmt.Fprintf(os.Stderr, "krblint: %s: %v\n", *file, err)
		os.Exit(2)
	}
	findings := krb.Lint(cfg)

	var targets []krb.ResolveTarget
	if *resolve {
		targets = krb.Resolve(cfg, *timeout)
	}

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(findings); err != nil {
			fmt.Fprintf(os.Stderr, "krblint: %v\n", err)
			os.Exit(1)
		}
	} else if len(findings) == 0 && len(targets) == 0 {
		fmt.Printf("%s: nothing to report\n", *file)
	} else {
		for _, f := range findings {
			where := f.Section
			if f.Key != "" {
				where += "." + f.Key
			}
			fmt.Printf("%-6s %-28s %s\n", f.Severity, where, f.Message)
			if f.Advice != "" {
				fmt.Printf("%-6s %-28s %s\n", "", "", "-> "+f.Advice)
			}
		}
		fmt.Printf("\n%d findings\n", len(findings))
	}

	if len(targets) > 0 {
		fmt.Println("\nResolved hosts")
		for _, t := range targets {
			switch {
			case t.Error != "":
				fmt.Printf("  %-40s DOES NOT RESOLVE: %s\n", t.Host, t.Error)
			case t.Port != "":
				fmt.Printf("  %-40s %s (port %s)\n", t.Host, t.Address, t.Port)
			default:
				fmt.Printf("  %-40s %s\n", t.Host, t.Address)
			}
		}
	}

	for _, t := range targets {
		if t.Error != "" {
			os.Exit(1)
		}
	}
	for _, f := range findings {
		if f.Severity == krb.High || (*strict && len(findings) > 0) {
			os.Exit(1)
		}
	}
}
