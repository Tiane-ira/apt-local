package deb

import (
	"bufio"
	"fmt"
	"io"
	"strings"
)

// Stanza holds parsed Debian RFC822-style control fields (preserving insertion order of keys).
type Stanza struct {
	Fields map[string]string
	Order  []string
}

// Get returns the trimmed field value (case-insensitive key lookup).
func (s Stanza) Get(key string) string {
	return s.Fields[strings.ToLower(key)]
}

// ParseStanzas parses one or more Debian control/Packages/status stanzas separated by blank lines.
func ParseStanzas(r io.Reader) ([]Stanza, error) {
	scanner := bufio.NewScanner(r)
	// Debian status / Packages stanzas can have large Description or Conffiles fields.
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)

	var stanzas []Stanza
	var cur *Stanza
	var lastKey string

	flush := func() {
		if cur != nil && len(cur.Fields) > 0 {
			stanzas = append(stanzas, *cur)
		}
		cur = nil
		lastKey = ""
	}

	for scanner.Scan() {
		line := strings.TrimSuffix(scanner.Text(), "\r")
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}

		if cur == nil {
			cur = &Stanza{Fields: make(map[string]string)}
		}

		if line[0] == ' ' || line[0] == '\t' {
			if lastKey == "" {
				return nil, fmt.Errorf("unexpected continuation line %q", line)
			}
			cont := strings.TrimSpace(line)
			if cont == "." {
				cont = ""
			}
			if cur.Fields[lastKey] == "" {
				cur.Fields[lastKey] = cont
			} else {
				cur.Fields[lastKey] += "\n" + cont
			}
			continue
		}

		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			return nil, fmt.Errorf("malformed control line %q", line)
		}
		key := strings.ToLower(strings.TrimSpace(line[:colon]))
		val := strings.TrimSpace(line[colon+1:])
		if _, exists := cur.Fields[key]; !exists {
			cur.Order = append(cur.Order, key)
		}
		cur.Fields[key] = val
		lastKey = key
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan control stanzas: %w", err)
	}
	flush()
	return stanzas, nil
}

// DepAlternative represents one option inside an OR-group, e.g. "libfoo (>= 1.2)".
type DepAlternative struct {
	Name    string
	Arch    string
	Op      string
	Version string
}

// DepClause is a disjunction of alternatives: A | B.
type DepClause []DepAlternative

// ParseDepList parses Debian dependency fields (Depends, Pre-Depends, Conflicts, Breaks, Provides).
func ParseDepList(raw string) ([]DepClause, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}

	var clauses []DepClause
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		var clause DepClause
		for _, altRaw := range strings.Split(part, "|") {
			alt, err := parseDepAlternative(altRaw)
			if err != nil {
				return nil, err
			}
			clause = append(clause, alt)
		}
		clauses = append(clauses, clause)
	}
	return clauses, nil
}

func parseDepAlternative(raw string) (DepAlternative, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return DepAlternative{}, fmt.Errorf("empty dependency alternative")
	}

	var alt DepAlternative
	if idx := strings.IndexByte(s, '('); idx >= 0 {
		end := strings.LastIndexByte(s, ')')
		if end < idx {
			return DepAlternative{}, fmt.Errorf("unclosed version constraint in %q", raw)
		}
		pkgPart := strings.TrimSpace(s[:idx])
		verPart := strings.TrimSpace(s[idx+1 : end])
		splitPkgArch(&alt, pkgPart)

		if err := parseConstraint(&alt, verPart); err != nil {
			return DepAlternative{}, fmt.Errorf("in %q: %w", raw, err)
		}
		return alt, nil
	}

	// Ignore optional build-profile or arch-restriction brackets if present in source-like lists.
	if idx := strings.IndexByte(s, '['); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
	}
	splitPkgArch(&alt, s)
	return alt, nil
}

func splitPkgArch(alt *DepAlternative, pkgPart string) {
	if colon := strings.IndexByte(pkgPart, ':'); colon >= 0 {
		alt.Name = strings.TrimSpace(pkgPart[:colon])
		alt.Arch = strings.TrimSpace(pkgPart[colon+1:])
	} else {
		alt.Name = pkgPart
	}
}

func parseConstraint(alt *DepAlternative, verPart string) error {
	for _, op := range []string{"<<", "<=", ">=", ">>", "="} {
		if strings.HasPrefix(verPart, op) {
			alt.Op = op
			alt.Version = strings.TrimSpace(strings.TrimPrefix(verPart, op))
			if alt.Version == "" {
				return fmt.Errorf("missing version after %q", op)
			}
			return nil
		}
	}
	// Legacy single '<' or '>' aliases in very old packages.
	if strings.HasPrefix(verPart, "<") {
		alt.Op = "<="
		alt.Version = strings.TrimSpace(verPart[1:])
		return nil
	}
	if strings.HasPrefix(verPart, ">") {
		alt.Op = ">="
		alt.Version = strings.TrimSpace(verPart[1:])
		return nil
	}
	return fmt.Errorf("unknown operator in constraint %q", verPart)
}

// PackageMeta captures normalized metadata from a Debian control stanza.
type PackageMeta struct {
	Package      string
	Version      string
	Architecture string
	Status       string
	Essential    bool
	Depends      []DepClause
	PreDepends   []DepClause
	Provides     []DepClause
	Conflicts    []DepClause
	Breaks       []DepClause
	Replaces     []DepClause
	Raw          Stanza
}

// MetaFromStanza converts a parsed Stanza into PackageMeta.
func MetaFromStanza(s Stanza) (PackageMeta, error) {
	meta := PackageMeta{
		Package:      s.Get("Package"),
		Version:      s.Get("Version"),
		Architecture: s.Get("Architecture"),
		Status:       s.Get("Status"),
		Essential:    strings.EqualFold(s.Get("Essential"), "yes"),
		Raw:          s,
	}
	var err error
	if meta.Depends, err = ParseDepList(s.Get("Depends")); err != nil {
		return PackageMeta{}, fmt.Errorf("package %s Depends: %w", meta.Package, err)
	}
	if meta.PreDepends, err = ParseDepList(s.Get("Pre-Depends")); err != nil {
		return PackageMeta{}, fmt.Errorf("package %s Pre-Depends: %w", meta.Package, err)
	}
	if meta.Provides, err = ParseDepList(s.Get("Provides")); err != nil {
		return PackageMeta{}, fmt.Errorf("package %s Provides: %w", meta.Package, err)
	}
	if meta.Conflicts, err = ParseDepList(s.Get("Conflicts")); err != nil {
		return PackageMeta{}, fmt.Errorf("package %s Conflicts: %w", meta.Package, err)
	}
	if meta.Breaks, err = ParseDepList(s.Get("Breaks")); err != nil {
		return PackageMeta{}, fmt.Errorf("package %s Breaks: %w", meta.Package, err)
	}
	if meta.Replaces, err = ParseDepList(s.Get("Replaces")); err != nil {
		return PackageMeta{}, fmt.Errorf("package %s Replaces: %w", meta.Package, err)
	}
	return meta, nil
}
