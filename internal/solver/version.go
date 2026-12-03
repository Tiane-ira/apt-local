package solver

import (
	"strconv"
	"strings"
)

// CompareVersions compares two Debian package versions per Debian Policy §5.6.12.
// Returns -1 if a < b, 0 if a == b, and 1 if a > b.
func CompareVersions(a, b string) int {
	ea, ua, ra := splitDebianVersion(a)
	eb, ub, rb := splitDebianVersion(b)

	if ea < eb {
		return -1
	}
	if ea > eb {
		return 1
	}
	if cmp := compareDebianPart(ua, ub); cmp != 0 {
		return cmp
	}
	return compareDebianPart(ra, rb)
}

// Satisfies checks whether installedVer satisfies constraint (op reqVer).
func Satisfies(installedVer, op, reqVer string) bool {
	if op == "" {
		return true
	}
	cmp := CompareVersions(installedVer, reqVer)
	switch op {
	case "<<":
		return cmp < 0
	case "<=":
		return cmp <= 0
	case "=":
		return cmp == 0
	case ">=":
		return cmp >= 0
	case ">>":
		return cmp > 0
	default:
		return false
	}
}

func splitDebianVersion(v string) (epoch int, upstream, revision string) {
	if colon := strings.IndexByte(v, ':'); colon >= 0 {
		if e, err := strconv.Atoi(v[:colon]); err == nil {
			epoch = e
		}
		v = v[colon+1:]
	}
	if dash := strings.LastIndexByte(v, '-'); dash >= 0 {
		upstream = v[:dash]
		revision = v[dash+1:]
	} else {
		upstream = v
	}
	return epoch, upstream, revision
}

func compareDebianPart(a, b string) int {
	ia, ib := 0, 0
	for ia < len(a) || ib < len(b) {
		// Compare non-digit segment.
		for (ia < len(a) && !isDigit(a[ia])) || (ib < len(b) && !isDigit(b[ib])) {
			ca := byte(0)
			if ia < len(a) && !isDigit(a[ia]) {
				ca = a[ia]
			}
			cb := byte(0)
			if ib < len(b) && !isDigit(b[ib]) {
				cb = b[ib]
			}
			if ca != cb {
				return orderWeight(ca) - orderWeight(cb)
			}
			if ia < len(a) && !isDigit(a[ia]) {
				ia++
			}
			if ib < len(b) && !isDigit(b[ib]) {
				ib++
			}
		}

		// Skip leading zeros in digit segments.
		for ia < len(a) && a[ia] == '0' {
			ia++
		}
		for ib < len(b) && b[ib] == '0' {
			ib++
		}

		// Compare equal-length digit runs; longer numeric value wins.
		startA := ia
		for ia < len(a) && isDigit(a[ia]) {
			ia++
		}
		startB := ib
		for ib < len(b) && isDigit(b[ib]) {
			ib++
		}
		lenA := ia - startA
		lenB := ib - startB
		if lenA != lenB {
			if lenA < lenB {
				return -1
			}
			return 1
		}
		if segA, segB := a[startA:ia], b[startB:ib]; segA != segB {
			if segA < segB {
				return -1
			}
			return 1
		}
	}
	return 0
}

func isDigit(c byte) bool {
	return c >= '0' && c <= '9'
}

func orderWeight(c byte) int {
	if c == '~' {
		return -1
	}
	if c == 0 {
		return 0
	}
	if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') {
		return int(c)
	}
	return int(c) + 256
}
