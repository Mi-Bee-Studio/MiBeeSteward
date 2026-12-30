// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later; see LICENSE for the full text. A commercial
// license is available for use cases the AGPL does not accommodate; see
// LICENSE-COMMERCIAL.md.

package version

import (
	"strconv"
	"strings"
)

// Normalize returns the canonical display/comparison form of an agent or
// center version string.
//
//   - Legacy agents reported "mibee-agent-rs/<ver>" or "mibee-agent/<ver>";
//     those prefixes are stripped.
//   - Release tags are the single source of truth, so numeric versions get a
//     leading "v" (Cargo's legacy "0.2.4" becomes "v0.2.4").
//   - Dev/unknown builds keep the literal "dev" so they never look like a
//     real release.
//
// Unparseable non-empty strings are returned trimmed but otherwise untouched
// (the UI can still show whatever the agent claimed).
func Normalize(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	for _, prefix := range []string{"mibee-agent-rs/", "mibee-agent/", "mibee-steward/"} {
		if strings.HasPrefix(strings.ToLower(s), prefix) {
			s = strings.TrimSpace(s[len(prefix):])
			break
		}
	}
	if s == "" {
		return ""
	}
	lower := strings.ToLower(s)
	if lower == "dev" || strings.HasPrefix(lower, "dev-") || strings.HasPrefix(lower, "dev+") {
		return "dev"
	}
	if sv, ok := parseSemver(s); ok {
		return "v" + sv.String()
	}
	return s
}

// Valid reports whether raw normalizes to a parseable semantic version.
func Valid(raw string) bool {
	_, ok := parseSemver(strings.TrimPrefix(Normalize(raw), "v"))
	return ok
}

// IsDev reports whether raw is a dev/unknown build. Non-semver strings count
// as dev so they never satisfy a real minimum version.
func IsDev(raw string) bool {
	n := Normalize(raw)
	if n == "" || n == "dev" {
		return true
	}
	if strings.Contains(strings.ToLower(n), "dirty") {
		return true
	}
	return !Valid(n)
}

// IsPrerelease reports whether raw is a valid semver with a pre-release part.
func IsPrerelease(raw string) bool {
	sv, ok := parseSemver(strings.TrimPrefix(Normalize(raw), "v"))
	return ok && sv.pre != ""
}

// Compare orders two version strings. Parseable semver versions sort above
// dev/unparseable ones; pre-releases sort below their corresponding release;
// build metadata is ignored.
func Compare(a, b string) int {
	an, bn := Normalize(a), Normalize(b)
	asv, aok := parseSemver(strings.TrimPrefix(an, "v"))
	bsv, bok := parseSemver(strings.TrimPrefix(bn, "v"))
	if aok && bok {
		return compareSemver(asv, bsv)
	}
	if aok != bok {
		if aok {
			return 1
		}
		return -1
	}
	return strings.Compare(an, bn)
}

// AtLeast reports whether raw version v satisfies min. An empty or dev/unknown
// minimum imposes no restriction; a dev/unknown v never satisfies a real min.
func AtLeast(v, minVer string) bool {
	if strings.TrimSpace(minVer) == "" || IsDev(minVer) {
		return true
	}
	if !Valid(minVer) {
		return true
	}
	if IsDev(v) || !Valid(v) {
		return false
	}
	return Compare(v, minVer) >= 0
}

// Equal reports whether two version strings normalize to the same release,
// ignoring build metadata.
func Equal(a, b string) bool {
	if Normalize(a) == Normalize(b) {
		return true
	}
	return Valid(a) && Valid(b) && Compare(a, b) == 0
}

type semver struct {
	major, minor, patch int
	pre                 string
	build               string
}

func (s semver) String() string {
	out := strconv.Itoa(s.major) + "." + strconv.Itoa(s.minor) + "." + strconv.Itoa(s.patch)
	if s.pre != "" {
		out += "-" + s.pre
	}
	if s.build != "" {
		out += "+" + s.build
	}
	return out
}

func parseSemver(s string) (semver, bool) {
	if s == "" {
		return semver{}, false
	}
	var out semver
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		out.build = s[idx+1:]
		s = s[:idx]
		if out.build == "" {
			return semver{}, false
		}
	}
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		out.pre = s[idx+1:]
		s = s[:idx]
		if out.pre == "" {
			return semver{}, false
		}
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return semver{}, false
	}
	for i, p := range parts {
		if p == "" {
			return semver{}, false
		}
		if len(p) > 1 && p[0] == '0' {
			return semver{}, false
		}
		for _, c := range p {
			if c < '0' || c > '9' {
				return semver{}, false
			}
		}
		n, err := strconv.Atoi(p)
		if err != nil {
			return semver{}, false
		}
		switch i {
		case 0:
			out.major = n
		case 1:
			out.minor = n
		case 2:
			out.patch = n
		}
	}
	if out.pre != "" {
		for _, ident := range strings.Split(out.pre, ".") {
			if ident == "" {
				return semver{}, false
			}
			if isNumeric(ident) && len(ident) > 1 && ident[0] == '0' {
				return semver{}, false
			}
		}
	}
	return out, true
}

func isNumeric(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func compareSemver(a, b semver) int {
	if a.major != b.major {
		return cmpInt(a.major, b.major)
	}
	if a.minor != b.minor {
		return cmpInt(a.minor, b.minor)
	}
	if a.patch != b.patch {
		return cmpInt(a.patch, b.patch)
	}
	if a.pre == b.pre {
		return 0
	}
	if a.pre == "" {
		return 1
	}
	if b.pre == "" {
		return -1
	}
	ap, bp := strings.Split(a.pre, "."), strings.Split(b.pre, ".")
	for i := 0; i < len(ap) && i < len(bp); i++ {
		if ap[i] == bp[i] {
			continue
		}
		an, bn := isNumeric(ap[i]), isNumeric(bp[i])
		switch {
		case an && bn:
			ai, _ := strconv.Atoi(ap[i])
			bi, _ := strconv.Atoi(bp[i])
			if ai != bi {
				return cmpInt(ai, bi)
			}
		case an && !bn:
			return -1
		case !an && bn:
			return 1
		default:
			return strings.Compare(ap[i], bp[i])
		}
	}
	return cmpInt(len(ap), len(bp))
}

func cmpInt(a, b int) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}
