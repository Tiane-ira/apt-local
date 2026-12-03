package solver

import (
	"fmt"
	"sort"
	"strings"

	"github.com/apt-local/apt-local/internal/db"
	"github.com/apt-local/apt-local/internal/deb"
)

// Candidate represents an installable package in the solver's available pool.
type Candidate struct {
	Meta     deb.PackageMeta
	DebPath  string
	MaxGlibc string
}

// MissingDep describes an unsatisfied dependency encountered during resolution.
type MissingDep struct {
	RequiredBy string
	Clause     deb.DepClause
}

func (m MissingDep) String() string {
	var alts []string
	for _, a := range m.Clause {
		if a.Op != "" {
			alts = append(alts, fmt.Sprintf("%s (%s %s)", a.Name, a.Op, a.Version))
		} else {
			alts = append(alts, a.Name)
		}
	}
	return fmt.Sprintf("%s requires %s", m.RequiredBy, strings.Join(alts, " | "))
}

// ConflictError describes a package conflict or ABI incompatibility.
type ConflictError struct {
	Reason string
}

// Plan is the output of dependency resolution.
type Plan struct {
	InstallOrder []Candidate
	FromHost     []string
	FromUser     []string
	Missing      []MissingDep
	Conflicts    []ConflictError
}

func (p Plan) OK() bool {
	return len(p.Missing) == 0 && len(p.Conflicts) == 0
}

// Options configures solver behavior (host-aware vs isolated, target arch, ABI checks).
type Options struct {
	TargetArch string
	HostGlibc  string // Empty skips host ABI check (e.g. isolated mode).
	HostPkgs   map[string]db.InstalledPackage
	UserPkgs   map[string]db.InstalledPackage
	Pool       []Candidate
}

// Resolve computes an ordered installation plan for the requested root package names.
func Resolve(roots []string, opts Options) Plan {
	if opts.TargetArch == "" {
		opts.TargetArch = "amd64"
	}

	// Build candidate index keeping highest version per package for compatible arch.
	byName := make(map[string][]Candidate)
	provides := make(map[string][]Candidate)
	for _, c := range opts.Pool {
		if !archCompatible(c.Meta.Architecture, opts.TargetArch) {
			continue
		}
		byName[c.Meta.Package] = append(byName[c.Meta.Package], c)
		for _, clause := range c.Meta.Provides {
			for _, p := range clause {
				provides[p.Name] = append(provides[p.Name], c)
			}
		}
	}
	for k := range byName {
		sort.Slice(byName[k], func(i, j int) bool {
			return CompareVersions(byName[k][i].Meta.Version, byName[k][j].Meta.Version) > 0
		})
	}
	for k := range provides {
		sort.Slice(provides[k], func(i, j int) bool {
			return CompareVersions(provides[k][i].Meta.Version, provides[k][j].Meta.Version) > 0
		})
	}

	// Build virtual provides index for already installed packages (host + user).
	installedProvides := make(map[string][]db.InstalledPackage)
	indexInstalledProvides := func(pkgs map[string]db.InstalledPackage) {
		for _, pkg := range pkgs {
			for _, clause := range pkg.Meta.Provides {
				for _, p := range clause {
					installedProvides[p.Name] = append(installedProvides[p.Name], pkg)
				}
			}
		}
	}
	indexInstalledProvides(opts.UserPkgs)
	indexInstalledProvides(opts.HostPkgs)

	var plan Plan
	selected := make(map[string]Candidate)
	hostUsed := make(map[string]bool)
	userUsed := make(map[string]bool)
	visiting := make(map[string]bool)

	checkInstalled := func(alt deb.DepAlternative) (string, bool) {
		if u, ok := opts.UserPkgs[alt.Name]; ok && Satisfies(u.Meta.Version, alt.Op, alt.Version) {
			return "user", true
		}
		if h, ok := opts.HostPkgs[alt.Name]; ok && Satisfies(h.Meta.Version, alt.Op, alt.Version) {
			return "host", true
		}
		if alt.Op == "" {
			for _, prov := range installedProvides[alt.Name] {
				return prov.Source, true
			}
		} else {
			for _, prov := range installedProvides[alt.Name] {
				for _, cl := range prov.Meta.Provides {
					for _, p := range cl {
						if p.Name == alt.Name && p.Version != "" && Satisfies(p.Version, alt.Op, alt.Version) {
							return prov.Source, true
						}
					}
				}
			}
		}
		return "", false
	}

	findCandidate := func(alt deb.DepAlternative) (Candidate, bool) {
		for _, c := range byName[alt.Name] {
			if Satisfies(c.Meta.Version, alt.Op, alt.Version) {
				return c, true
			}
		}
		for _, c := range provides[alt.Name] {
			if alt.Op == "" {
				return c, true
			}
			for _, cl := range c.Meta.Provides {
				for _, p := range cl {
					if p.Name == alt.Name && p.Version != "" && Satisfies(p.Version, alt.Op, alt.Version) {
						return c, true
					}
				}
			}
		}
		return Candidate{}, false
	}

	var resolvePkg func(c Candidate)
	resolvePkg = func(c Candidate) {
		name := c.Meta.Package
		if _, ok := selected[name]; ok || visiting[name] {
			return
		}
		visiting[name] = true

		if opts.HostGlibc != "" && c.MaxGlibc != "" && deb.CompareGlibcTags(c.MaxGlibc, opts.HostGlibc) > 0 {
			plan.Conflicts = append(plan.Conflicts, ConflictError{
				Reason: fmt.Sprintf("package %s requires %s, which is newer than host %s (use an isolated env)",
					name, c.MaxGlibc, opts.HostGlibc),
			})
		}

		// Pre-Depends must be resolved before Depends.
		allClauses := make([]deb.DepClause, 0, len(c.Meta.PreDepends)+len(c.Meta.Depends))
		allClauses = append(allClauses, c.Meta.PreDepends...)
		allClauses = append(allClauses, c.Meta.Depends...)

		for _, clause := range allClauses {
			// Check if any alternative is already selected in this plan.
			satisfied := false
			for _, alt := range clause {
				if sel, ok := selected[alt.Name]; ok && Satisfies(sel.Meta.Version, alt.Op, alt.Version) {
					satisfied = true
					break
				}
			}
			if satisfied {
				continue
			}

			// Check if any alternative is already installed in user env or host baseline.
			for _, alt := range clause {
				if src, ok := checkInstalled(alt); ok {
					if src == "host" {
						hostUsed[alt.Name] = true
					} else {
						userUsed[alt.Name] = true
					}
					satisfied = true
					break
				}
			}
			if satisfied {
				continue
			}

			// Otherwise pick the first matching candidate from the available pool.
			var chosen Candidate
			var found bool
			for _, alt := range clause {
				if cand, ok := findCandidate(alt); ok {
					chosen = cand
					found = true
					break
				}
			}
			if !found {
				plan.Missing = append(plan.Missing, MissingDep{
					RequiredBy: name,
					Clause:     clause,
				})
				continue
			}
			resolvePkg(chosen)
		}

		visiting[name] = false
		selected[name] = c
		plan.InstallOrder = append(plan.InstallOrder, c)
	}

	for _, rootName := range roots {
		cands := byName[rootName]
		if len(cands) == 0 {
			plan.Missing = append(plan.Missing, MissingDep{
				RequiredBy: "<cli>",
				Clause:     deb.DepClause{{Name: rootName}},
			})
			continue
		}
		resolvePkg(cands[0])
	}

	// Check Conflicts/Breaks across selected packages and installed packages.
	for _, c := range plan.InstallOrder {
		checkConflictClauses(c.Meta.Package, c.Meta.Conflicts, "Conflicts", selected, opts.UserPkgs, &plan)
		checkConflictClauses(c.Meta.Package, c.Meta.Breaks, "Breaks", selected, opts.UserPkgs, &plan)
	}

	for k := range hostUsed {
		plan.FromHost = append(plan.FromHost, k)
	}
	for k := range userUsed {
		plan.FromUser = append(plan.FromUser, k)
	}
	sort.Strings(plan.FromHost)
	sort.Strings(plan.FromUser)

	return plan
}

func checkConflictClauses(pkg string, clauses []deb.DepClause, kind string, selected map[string]Candidate, userPkgs map[string]db.InstalledPackage, plan *Plan) {
	for _, clause := range clauses {
		for _, alt := range clause {
			if alt.Name == pkg {
				continue
			}
			if sel, ok := selected[alt.Name]; ok && Satisfies(sel.Meta.Version, alt.Op, alt.Version) {
				plan.Conflicts = append(plan.Conflicts, ConflictError{
					Reason: fmt.Sprintf("%s %s with selected package %s (%s)", pkg, kind, alt.Name, sel.Meta.Version),
				})
			}
			if usr, ok := userPkgs[alt.Name]; ok && Satisfies(usr.Meta.Version, alt.Op, alt.Version) {
				plan.Conflicts = append(plan.Conflicts, ConflictError{
					Reason: fmt.Sprintf("%s %s with installed package %s (%s)", pkg, kind, alt.Name, usr.Meta.Version),
				})
			}
		}
	}
}

func archCompatible(pkgArch, targetArch string) bool {
	return pkgArch == "" || pkgArch == "all" || pkgArch == targetArch
}
