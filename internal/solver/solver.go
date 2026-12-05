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
	Reason           string
	NeedsFullRebuild bool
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

// NeedsFullRebuild reports whether any conflict was caused by a locked core package
// or base runtime ABI incompatibility.
func (p Plan) NeedsFullRebuild() bool {
	for _, c := range p.Conflicts {
		if c.NeedsFullRebuild {
			return true
		}
	}
	return false
}

// Options configures solver behavior (host-aware vs isolated, target arch, ABI checks).
type Options struct {
	TargetArch           string
	HostGlibc            string // Empty skips host ABI check (e.g. isolated mode).
	HostPkgs             map[string]db.InstalledPackage
	UserPkgs             map[string]db.InstalledPackage
	Pool                 []Candidate
	LockedPkgs           map[string]bool // Core packages in HostPkgs/UserPkgs that must not be upgraded.
	SkipInstalledRoots   bool            // Skip root packages already installed in UserPkgs/HostPkgs.
	SkipSameVersionRoots bool            // Skip root packages already installed at the exact same version.
	PreferPoolOverUser   bool            // Prefer Pool candidates over existing UserPkgs so archive imports overwrite same/older packages.
	CheckHostConflicts   bool            // Also check Conflicts/Breaks against HostPkgs (e.g. runtime-delta).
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

	lockedInstalledVersion := func(pkgName string) (string, bool) {
		if !opts.LockedPkgs[pkgName] {
			return "", false
		}
		if u, ok := opts.UserPkgs[pkgName]; ok {
			return u.Meta.Version, true
		}
		if h, ok := opts.HostPkgs[pkgName]; ok {
			return h.Meta.Version, true
		}
		return "", false
	}

	var resolvePkg func(c Candidate)
	resolvePkg = func(c Candidate) {
		name := c.Meta.Package
		if _, ok := selected[name]; ok || visiting[name] {
			return
		}
		if instVer, locked := lockedInstalledVersion(name); locked {
			plan.Conflicts = append(plan.Conflicts, ConflictError{
				Reason:           fmt.Sprintf("locked core package %s (%s) cannot be upgraded to %s", name, instVer, c.Meta.Version),
				NeedsFullRebuild: true,
			})
			return
		}
		visiting[name] = true

		if opts.HostGlibc != "" && c.MaxGlibc != "" && deb.CompareGlibcTags(c.MaxGlibc, opts.HostGlibc) > 0 {
			plan.Conflicts = append(plan.Conflicts, ConflictError{
				Reason: fmt.Sprintf("package %s requires %s, which is newer than host %s (use an isolated env)",
					name, c.MaxGlibc, opts.HostGlibc),
				NeedsFullRebuild: opts.CheckHostConflicts || len(opts.LockedPkgs) > 0,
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

			tryPool := func() (Candidate, string, bool) {
				var lockErr string
				for _, alt := range clause {
					if cand, ok := findCandidate(alt); ok {
						if instVer, locked := lockedInstalledVersion(cand.Meta.Package); locked {
							if lockErr == "" {
								lockErr = fmt.Sprintf("locked core package %s (%s) cannot be upgraded to %s (required by %s)",
									cand.Meta.Package, instVer, cand.Meta.Version, name)
							}
							continue
						}
						return cand, "", true
					}
				}
				return Candidate{}, lockErr, false
			}

			tryInstalled := func() bool {
				for _, alt := range clause {
					if src, ok := checkInstalled(alt); ok {
						if src == "host" {
							hostUsed[alt.Name] = true
						} else {
							userUsed[alt.Name] = true
						}
						return true
					}
				}
				return false
			}

			var chosen Candidate
			var found bool
			var lockErr string
			if opts.PreferPoolOverUser {
				chosen, lockErr, found = tryPool()
				if !found && lockErr == "" && tryInstalled() {
					continue
				}
			} else {
				if tryInstalled() {
					continue
				}
				chosen, lockErr, found = tryPool()
			}

			if !found {
				if lockErr != "" {
					plan.Conflicts = append(plan.Conflicts, ConflictError{
						Reason:           lockErr,
						NeedsFullRebuild: true,
					})
				} else {
					plan.Missing = append(plan.Missing, MissingDep{
						RequiredBy: name,
						Clause:     clause,
					})
				}
				continue
			}
			resolvePkg(chosen)
		}

		visiting[name] = false
		selected[name] = c
		plan.InstallOrder = append(plan.InstallOrder, c)
	}

	for _, rootName := range roots {
		if opts.SkipInstalledRoots {
			if src, ok := checkInstalled(deb.DepAlternative{Name: rootName}); ok {
				if src == "host" {
					hostUsed[rootName] = true
				} else {
					userUsed[rootName] = true
				}
				continue
			}
		}
		cands := byName[rootName]
		if len(cands) == 0 {
			plan.Missing = append(plan.Missing, MissingDep{
				RequiredBy: "<cli>",
				Clause:     deb.DepClause{{Name: rootName}},
			})
			continue
		}
		if opts.SkipSameVersionRoots {
			if u, ok := opts.UserPkgs[rootName]; ok && u.Meta.Version == cands[0].Meta.Version {
				userUsed[rootName] = true
				continue
			}
			if h, ok := opts.HostPkgs[rootName]; ok && h.Meta.Version == cands[0].Meta.Version {
				hostUsed[rootName] = true
				continue
			}
		}
		resolvePkg(cands[0])
	}

	// Check Conflicts/Breaks across selected packages and installed packages.
	for _, c := range plan.InstallOrder {
		checkConflictClauses(c.Meta.Package, c.Meta.Conflicts, "Conflicts", selected, opts.UserPkgs, opts.HostPkgs, opts.CheckHostConflicts, opts.LockedPkgs, &plan)
		checkConflictClauses(c.Meta.Package, c.Meta.Breaks, "Breaks", selected, opts.UserPkgs, opts.HostPkgs, opts.CheckHostConflicts, opts.LockedPkgs, &plan)
	}
	// Check reverse Conflicts/Breaks from existing packages against newly selected/upgraded packages,
	// and verify upgrades do not break existing or locked core packages' dependencies.
	checkReverseInstalled := func(pkgs map[string]db.InstalledPackage, label string) {
		for pkgName, inst := range pkgs {
			if _, upgraded := selected[pkgName]; upgraded {
				continue
			}
			checkInstalledConflictClauses(pkgName, inst.Meta.Conflicts, "Conflicts", label, selected, opts.LockedPkgs[pkgName], &plan)
			checkInstalledConflictClauses(pkgName, inst.Meta.Breaks, "Breaks", label, selected, opts.LockedPkgs[pkgName], &plan)
			if opts.LockedPkgs[pkgName] || (opts.PreferPoolOverUser && label == "installed") {
				checkInstalledDependsAgainstUpgrades(pkgName, inst.Meta, selected, opts.UserPkgs, opts.LockedPkgs[pkgName], &plan)
			}
		}
	}
	checkReverseInstalled(opts.UserPkgs, "installed")
	if opts.CheckHostConflicts {
		checkReverseInstalled(opts.HostPkgs, "base runtime")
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

func checkConflictClauses(pkg string, clauses []deb.DepClause, kind string, selected map[string]Candidate, userPkgs, hostPkgs map[string]db.InstalledPackage, checkHost bool, lockedPkgs map[string]bool, plan *Plan) {
	for _, clause := range clauses {
		for _, alt := range clause {
			if alt.Name == pkg {
				continue
			}
			if sel, ok := selected[alt.Name]; ok && Satisfies(sel.Meta.Version, alt.Op, alt.Version) {
				plan.Conflicts = append(plan.Conflicts, ConflictError{
					Reason:           fmt.Sprintf("%s %s with selected package %s (%s)", pkg, kind, alt.Name, sel.Meta.Version),
					NeedsFullRebuild: lockedPkgs[alt.Name],
				})
			}
			if _, upgraded := selected[alt.Name]; !upgraded {
				if usr, ok := userPkgs[alt.Name]; ok && Satisfies(usr.Meta.Version, alt.Op, alt.Version) {
					plan.Conflicts = append(plan.Conflicts, ConflictError{
						Reason:           fmt.Sprintf("%s %s with installed package %s (%s)", pkg, kind, alt.Name, usr.Meta.Version),
						NeedsFullRebuild: lockedPkgs[alt.Name],
					})
				}
				if checkHost {
					if hst, ok := hostPkgs[alt.Name]; ok && Satisfies(hst.Meta.Version, alt.Op, alt.Version) {
						plan.Conflicts = append(plan.Conflicts, ConflictError{
							Reason:           fmt.Sprintf("%s %s with base runtime package %s (%s)", pkg, kind, alt.Name, hst.Meta.Version),
							NeedsFullRebuild: lockedPkgs[alt.Name],
						})
					}
				}
			}
		}
	}
}

func checkInstalledConflictClauses(instPkg string, clauses []deb.DepClause, kind, label string, selected map[string]Candidate, isLocked bool, plan *Plan) {
	for _, clause := range clauses {
		for _, alt := range clause {
			if alt.Name == instPkg {
				continue
			}
			if sel, ok := selected[alt.Name]; ok && Satisfies(sel.Meta.Version, alt.Op, alt.Version) {
				plan.Conflicts = append(plan.Conflicts, ConflictError{
					Reason:           fmt.Sprintf("%s package %s %s with selected package %s (%s)", label, instPkg, kind, alt.Name, sel.Meta.Version),
					NeedsFullRebuild: isLocked,
				})
			}
		}
	}
}

func checkInstalledDependsAgainstUpgrades(instPkg string, meta deb.PackageMeta, selected map[string]Candidate, userPkgs map[string]db.InstalledPackage, isLocked bool, plan *Plan) {
	allClauses := make([]deb.DepClause, 0, len(meta.PreDepends)+len(meta.Depends))
	allClauses = append(allClauses, meta.PreDepends...)
	allClauses = append(allClauses, meta.Depends...)
	for _, clause := range allClauses {
		mentionsSelected := false
		satisfied := false
		for _, alt := range clause {
			if sel, ok := selected[alt.Name]; ok {
				mentionsSelected = true
				if Satisfies(sel.Meta.Version, alt.Op, alt.Version) {
					satisfied = true
					break
				}
			} else if usr, ok := userPkgs[alt.Name]; ok && Satisfies(usr.Meta.Version, alt.Op, alt.Version) {
				satisfied = true
				break
			}
		}
		if mentionsSelected && !satisfied {
			prefix := "installed package"
			if isLocked {
				prefix = "locked core package"
			}
			plan.Conflicts = append(plan.Conflicts, ConflictError{
				Reason:           fmt.Sprintf("upgraded package breaks %s %s dependency (%s)", prefix, instPkg, MissingDep{RequiredBy: instPkg, Clause: clause}.String()),
				NeedsFullRebuild: isLocked,
			})
		}
	}
}

func archCompatible(pkgArch, targetArch string) bool {
	return pkgArch == "" || pkgArch == "all" || pkgArch == targetArch
}
