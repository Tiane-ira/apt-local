package solver

import (
	"testing"

	"github.com/apt-local/apt-local/internal/db"
	"github.com/apt-local/apt-local/internal/deb"
)

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.0", "1.0", 0},
		{"1.0-1", "1.0-2", -1},
		{"1.0~rc1", "1.0", -1},
		{"1.0~beta2", "1.0~rc1", -1},
		{"1:1.0", "99.0", 1},
		{"2.35-0ubuntu3.8", "2.35-0ubuntu3", 1},
		{"1.2.10", "1.2.2", 1},
		{"1.0+git1", "1.0a", 1}, // letters sort before '+' in Debian policy
	}
	for _, tc := range cases {
		got := CompareVersions(tc.a, tc.b)
		if (tc.want < 0 && got >= 0) || (tc.want > 0 && got <= 0) || (tc.want == 0 && got != 0) {
			t.Fatalf("CompareVersions(%q, %q) = %d, want sign %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestResolveHostAwareAndGlibcGuard(t *testing.T) {
	hostPkgs := map[string]db.InstalledPackage{
		"libc6": {
			Source: "host",
			Meta:   deb.PackageMeta{Package: "libc6", Version: "2.35-0ubuntu3", Architecture: "amd64"},
		},
	}

	pool := []Candidate{
		{
			DebPath:  "jq.deb",
			MaxGlibc: "GLIBC_2.34",
			Meta: deb.PackageMeta{
				Package:      "jq",
				Version:      "1.7-1",
				Architecture: "amd64",
				Depends: []deb.DepClause{
					{{Name: "libc6", Op: ">=", Version: "2.34"}},
					{{Name: "libonig5", Op: ">=", Version: "6.9.0"}},
				},
			},
		},
		{
			DebPath:  "libonig5.deb",
			MaxGlibc: "GLIBC_2.34",
			Meta: deb.PackageMeta{
				Package:      "libonig5",
				Version:      "6.9.9-1",
				Architecture: "amd64",
				Depends: []deb.DepClause{
					{{Name: "libc6", Op: ">=", Version: "2.14"}},
				},
			},
		},
	}

	plan := Resolve([]string{"jq"}, Options{
		TargetArch: "amd64",
		HostGlibc:  "GLIBC_2.35",
		HostPkgs:   hostPkgs,
		Pool:       pool,
	})
	if !plan.OK() {
		t.Fatalf("expected clean plan, got missing=%v conflicts=%v", plan.Missing, plan.Conflicts)
	}
	if len(plan.InstallOrder) != 2 || plan.InstallOrder[0].Meta.Package != "libonig5" || plan.InstallOrder[1].Meta.Package != "jq" {
		t.Fatalf("unexpected install order: %+v", plan.InstallOrder)
	}
	if len(plan.FromHost) != 1 || plan.FromHost[0] != "libc6" {
		t.Fatalf("expected libc6 satisfied from host, got %v", plan.FromHost)
	}

	// Now verify GLIBC ABI guard rejects package needing GLIBC_2.38 on GLIBC_2.35 host.
	pool[0].MaxGlibc = "GLIBC_2.38"
	badPlan := Resolve([]string{"jq"}, Options{
		TargetArch: "amd64",
		HostGlibc:  "GLIBC_2.35",
		HostPkgs:   hostPkgs,
		Pool:       pool,
	})
	if badPlan.OK() || len(badPlan.Conflicts) == 0 {
		t.Fatalf("expected GLIBC ABI conflict, got %+v", badPlan)
	}
}

func TestResolveLockedCoreAndNonCoreUpgrade(t *testing.T) {
	basePkgs := map[string]db.InstalledPackage{
		"libc6": {
			Source: "host",
			Meta:   deb.PackageMeta{Package: "libc6", Version: "2.39-0ubuntu8", Architecture: "amd64"},
		},
		"libssl3t64": {
			Source: "host",
			Meta:   deb.PackageMeta{Package: "libssl3t64", Version: "3.0.13-0ubuntu3.1", Architecture: "amd64"},
		},
	}
	locked := map[string]bool{"libc6": true}

	pool := []Candidate{
		{
			DebPath: "libc6-new.deb",
			Meta:    deb.PackageMeta{Package: "libc6", Version: "2.40-0ubuntu1", Architecture: "amd64"},
		},
		{
			DebPath: "libssl3t64-new.deb",
			Meta: deb.PackageMeta{
				Package:      "libssl3t64",
				Version:      "3.0.13-0ubuntu3.5",
				Architecture: "amd64",
				Breaks:       []deb.DepClause{{{Name: "libssl3t64", Op: "<<", Version: "3.0.13-0ubuntu3.5"}}},
			},
		},
		{
			DebPath: "pytool.deb",
			Meta: deb.PackageMeta{
				Package:      "pytool",
				Version:      "1.0-1",
				Architecture: "amd64",
				Depends: []deb.DepClause{
					{{Name: "libc6", Op: ">=", Version: "2.38"}},
					{{Name: "libssl3t64", Op: ">=", Version: "3.0.13-0ubuntu3.5"}},
				},
			},
		},
		{
			DebPath: "needs-new-libc.deb",
			Meta: deb.PackageMeta{
				Package:      "needs-new-libc",
				Version:      "1.0-1",
				Architecture: "amd64",
				Depends:      []deb.DepClause{{{Name: "libc6", Op: ">=", Version: "2.40"}}},
			},
		},
		{
			DebPath: "breaks-libc.deb",
			Meta: deb.PackageMeta{
				Package:      "breaks-libc",
				Version:      "1.0-1",
				Architecture: "amd64",
				Breaks:       []deb.DepClause{{{Name: "libc6", Op: "<<", Version: "2.40"}}},
			},
		},
	}

	// Non-core libssl3t64 should be upgraded while locked libc6 is reused.
	okPlan := Resolve([]string{"pytool"}, Options{
		TargetArch:         "amd64",
		HostPkgs:           basePkgs,
		Pool:               pool,
		LockedPkgs:         locked,
		SkipInstalledRoots: true,
		CheckHostConflicts: true,
	})
	if !okPlan.OK() {
		t.Fatalf("expected clean delta plan with non-core upgrade, got missing=%v conflicts=%v", okPlan.Missing, okPlan.Conflicts)
	}
	if len(okPlan.InstallOrder) != 2 || okPlan.InstallOrder[0].Meta.Package != "libssl3t64" || okPlan.InstallOrder[1].Meta.Package != "pytool" {
		t.Fatalf("unexpected install order: %+v", okPlan.InstallOrder)
	}

	// Requiring newer locked libc6 must fail with NeedsFullRebuild.
	lockPlan := Resolve([]string{"needs-new-libc"}, Options{
		TargetArch:         "amd64",
		HostPkgs:           basePkgs,
		Pool:               pool,
		LockedPkgs:         locked,
		SkipInstalledRoots: true,
		CheckHostConflicts: true,
	})
	if lockPlan.OK() || !lockPlan.NeedsFullRebuild() {
		t.Fatalf("expected locked core rebuild error, got %+v", lockPlan)
	}

	// Breaking locked libc6 must also fail with NeedsFullRebuild.
	breakPlan := Resolve([]string{"breaks-libc"}, Options{
		TargetArch:         "amd64",
		HostPkgs:           basePkgs,
		Pool:               pool,
		LockedPkgs:         locked,
		SkipInstalledRoots: true,
		CheckHostConflicts: true,
	})
	if breakPlan.OK() || !breakPlan.NeedsFullRebuild() {
		t.Fatalf("expected locked core Breaks error, got %+v", breakPlan)
	}
}
