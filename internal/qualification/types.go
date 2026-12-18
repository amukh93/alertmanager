// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0.

package qualification

// Source is supplied by the authenticated receiver adapter. The label alone
// cannot grant scrape authority. Never decode this structure from an alert.
type Source struct {
	Type           string
	VerifiedScrape bool
}

// TypeSettings is the global scope of all persistence rules. An empty
// selection disables new waits. Exclusions can only narrow the selection.
type TypeSettings struct {
	Included []string `json:"included_types"`
	Excluded []string `json:"excluded_types"`
}

// TypeFilter is a compiled immutable snapshot for the hot path.
type TypeFilter struct{ vmAlert bool }

func (s TypeSettings) Compile() (TypeFilter, error) {
	var f TypeFilter
	if len(s.Included) > 1 || len(s.Excluded) > 4 {
		return f, ErrInvalid
	}
	if len(s.Included) == 1 {
		if s.Included[0] != "vmalert" {
			return f, ErrInvalid
		}
		f.vmAlert = true
	}
	seen := map[string]bool{}
	for _, t := range s.Excluded {
		if seen[t] {
			return TypeFilter{}, ErrInvalid
		}
		seen[t] = true
		switch t {
		case "webhook", "smtp", "snmp":
		case "vmalert":
			f.vmAlert = false
		default:
			return TypeFilter{}, ErrInvalid
		}
	}
	return f, nil
}

func (f TypeFilter) Allows(src Source) bool {
	return f.vmAlert && src.VerifiedScrape && src.Type == "vmalert"
}
