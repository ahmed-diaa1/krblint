// Package krb parses a krb5.conf file and lints it.
package krb

import (
	"bufio"
	"fmt"
	"io"
	"strings"
)

// Section is one [name] block. krb5.conf sections can repeat (multiple
// [realms] blocks are legal), so they are kept in order.
type Section struct {
	Name   string
	Line   int
	Values map[string]string
	Order  []string
	// Subsections holds nested blocks, which only [realms] and [domain_realm]
	// use: realm name or hostname to a set of keys.
	Subsections map[string]map[string]string
	SubOrder    []string
}

// Config is a parsed krb5.conf.
type Config struct {
	Sections []*Section
}

// Get returns the value of key in the first section with this name.
func (c *Config) Get(section, key string) (string, bool) {
	for _, s := range c.Sections {
		if !strings.EqualFold(s.Name, section) {
			continue
		}
		if v, ok := s.Values[key]; ok {
			return v, true
		}
	}
	return "", false
}

// Section returns the first section with this name.
func (c *Config) Section(name string) *Section {
	for _, s := range c.Sections {
		if strings.EqualFold(s.Name, name) {
			return s
		}
	}
	return nil
}

// Parse reads a krb5.conf. The format is close to INI but not identical: keys
// can be repeated, values are whitespace separated lists, and a nested block
// opens with "name = {" and closes with "}".
func Parse(r io.Reader) (*Config, error) {
	cfg := &Config{}
	var current *Section
	var subsection string
	sc := bufio.NewScanner(r)
	line := 0
	for sc.Scan() {
		line++
		text := sc.Text()
		if i := strings.IndexAny(text, "#;"); i >= 0 {
			text = text[:i]
		}
		text = strings.TrimSpace(text)
		if text == "" {
			continue
		}
		if strings.HasPrefix(text, "[") && strings.HasSuffix(text, "]") {
			name := strings.TrimSpace(text[1 : len(text)-1])
			if name == "" {
				return nil, fmt.Errorf("line %d: empty section name", line)
			}
			current = &Section{Name: name, Line: line, Values: map[string]string{},
				Subsections: map[string]map[string]string{}}
			cfg.Sections = append(cfg.Sections, current)
			subsection = ""
			continue
		}
		if current == nil {
			return nil, fmt.Errorf("line %d: value outside any section", line)
		}
		if text == "}" {
			subsection = ""
			continue
		}
		key, value, ok := strings.Cut(text, "=")
		if !ok {
			return nil, fmt.Errorf("line %d: expected key = value, got %q", line, text)
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		if strings.HasPrefix(value, "{") {
			subsection = key
			if _, exists := current.Subsections[subsection]; !exists {
				current.Subsections[subsection] = map[string]string{}
				current.SubOrder = append(current.SubOrder, subsection)
			}
			continue
		}
		if subsection != "" {
			current.Subsections[subsection][key] = value
			continue
		}
		if _, exists := current.Values[key]; !exists {
			current.Order = append(current.Order, key)
		}
		current.Values[key] = value
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return cfg, nil
}
