package model

import (
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

var (
	cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

	tier1Ports = []int{23, 1433, 1521, 2375, 3306, 3389, 5432, 5985, 5986, 6379, 9200, 11211, 27017}
	tier2Ports = []int{21, 22, 445, 2049, 6443}
)

type PortTier int

const (
	TierNone PortTier = iota
	Tier1
	Tier2
)

// PortEntry pairs a sensitive port number with its assigned risk tier.
type PortEntry struct {
	Port int
	Tier PortTier
}

// PortPolicy defines the active Tier 1 and Tier 2 sensitive port lists.
type PortPolicy struct {
	Tier1 []int
	Tier2 []int
}

// DefaultPortPolicy returns a copy of the built-in v0.2.0 sensitive port policy.
func DefaultPortPolicy() PortPolicy {
	return PortPolicy{
		Tier1: slices.Clone(tier1Ports),
		Tier2: slices.Clone(tier2Ports),
	}
}

// NewPortPolicy constructs a validated PortPolicy in "merge" (default) or "replace" mode.
// When a port appears in both Tier 1 and Tier 2, Tier 1 takes precedence. Excluded ports
// are removed from both tiers.
func NewPortPolicy(mode string, tier1, tier2, exclude []int) (PortPolicy, error) {
	m := strings.ToLower(strings.TrimSpace(mode))
	if m == "" {
		m = "merge"
	}
	if m != "merge" && m != "replace" {
		return PortPolicy{}, fmt.Errorf("invalid sensitive_ports.mode %q (expected merge or replace)", mode)
	}
	for _, list := range []struct {
		name  string
		ports []int
	}{
		{"tier1", tier1},
		{"tier2", tier2},
		{"exclude", exclude},
	} {
		for _, port := range list.ports {
			if port < 1 || port > 65535 {
				return PortPolicy{}, fmt.Errorf("invalid port %d in sensitive_ports.%s (must be 1..65535)", port, list.name)
			}
		}
	}

	excluded := make(map[int]struct{}, len(exclude))
	for _, port := range exclude {
		excluded[port] = struct{}{}
	}

	t1Set := make(map[int]struct{})
	t2Set := make(map[int]struct{})
	if m == "merge" {
		for _, port := range tier1Ports {
			t1Set[port] = struct{}{}
		}
		for _, port := range tier2Ports {
			t2Set[port] = struct{}{}
		}
	}
	for _, port := range tier1 {
		t1Set[port] = struct{}{}
		delete(t2Set, port)
	}
	for _, port := range tier2 {
		if _, inT1 := t1Set[port]; !inT1 {
			t2Set[port] = struct{}{}
		}
	}
	for port := range excluded {
		delete(t1Set, port)
		delete(t2Set, port)
	}

	t1 := make([]int, 0, len(t1Set))
	for port := range t1Set {
		t1 = append(t1, port)
	}
	slices.Sort(t1)

	t2 := make([]int, 0, len(t2Set))
	for port := range t2Set {
		t2 = append(t2, port)
	}
	slices.Sort(t2)

	return PortPolicy{Tier1: t1, Tier2: t2}, nil
}

// Classify returns the highest sensitive port tier and matching ports covered by (proto, fromPort..toPort).
func (pp PortPolicy) Classify(proto string, fromPort, toPort int) (PortTier, []int) {
	p := NormalizeProtocol(proto)
	if p == "all" {
		if len(pp.Tier1) > 0 {
			return Tier1, slices.Clone(pp.Tier1)
		}
		if len(pp.Tier2) > 0 {
			return Tier2, slices.Clone(pp.Tier2)
		}
		return Tier1, nil
	}
	if p != "tcp" && p != "udp" {
		return TierNone, nil
	}
	if fromPort > toPort {
		return TierNone, nil
	}
	if fromPort <= 0 && toPort >= 65535 {
		if len(pp.Tier1) > 0 {
			return Tier1, slices.Clone(pp.Tier1)
		}
		if len(pp.Tier2) > 0 {
			return Tier2, slices.Clone(pp.Tier2)
		}
		return Tier1, nil
	}

	var matchedTier1 []int
	for _, port := range pp.Tier1 {
		if fromPort <= port && port <= toPort {
			matchedTier1 = append(matchedTier1, port)
		}
	}
	if len(matchedTier1) > 0 {
		return Tier1, matchedTier1
	}

	var matchedTier2 []int
	for _, port := range pp.Tier2 {
		if fromPort <= port && port <= toPort {
			matchedTier2 = append(matchedTier2, port)
		}
	}
	if len(matchedTier2) > 0 {
		return Tier2, matchedTier2
	}
	return TierNone, nil
}

// CoveredEntries returns all sensitive ports covered by (proto, fromPort..toPort), sorted by port ascending.
func (pp PortPolicy) CoveredEntries(proto string, fromPort, toPort int) []PortEntry {
	p := NormalizeProtocol(proto)
	if (p != "tcp" && p != "udp") || fromPort > toPort {
		return nil
	}
	var out []PortEntry
	for _, port := range pp.Tier1 {
		if fromPort <= port && port <= toPort {
			out = append(out, PortEntry{Port: port, Tier: Tier1})
		}
	}
	for _, port := range pp.Tier2 {
		if fromPort <= port && port <= toPort {
			out = append(out, PortEntry{Port: port, Tier: Tier2})
		}
	}
	slices.SortFunc(out, func(a, b PortEntry) int {
		if a.Port < b.Port {
			return -1
		}
		if a.Port > b.Port {
			return 1
		}
		return 0
	})
	return out
}

// IsSensitive reports whether (proto, port) matches any Tier 1 or Tier 2 port in pp.
func (pp PortPolicy) IsSensitive(proto string, port int) bool {
	tier, _ := pp.Classify(proto, port, port)
	return tier != TierNone
}

// NormalizeProtocol maps AWS/Terraform protocol names and numbers to canonical lowercase names.
func NormalizeProtocol(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "-1", "all":
		return "all"
	case "6", "tcp":
		return "tcp"
	case "17", "udp":
		return "udp"
	case "1", "icmp":
		return "icmp"
	case "58", "icmpv6":
		return "icmpv6"
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

func NormalizeCIDR(raw string) (string, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(raw))
	if err != nil {
		return "", fmt.Errorf("invalid CIDR %q: %w", raw, err)
	}
	return p.Masked().String(), nil
}

func IsAnyCIDR(raw string) bool {
	p, err := netip.ParsePrefix(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	return p.Masked().Bits() == 0
}

// IsBroadCIDR reports whether raw covers IPv4 <= /16 or IPv6 <= /48.
func IsBroadCIDR(raw string) bool {
	p, err := netip.ParsePrefix(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	p = p.Masked()
	if p.Addr().Is4() {
		return p.Bits() <= 16
	}
	return p.Bits() <= 48
}

func IsPublicIP(raw string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() ||
		addr.IsUnspecified() ||
		addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		cgnatPrefix.Contains(addr) {
		return false
	}
	return true
}

// ParseDurationDays parses Go durations (e.g., 24h, 60s) and day suffixes (e.g., 7d, 14d).
func ParseDurationDays(raw string) (time.Duration, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, fmt.Errorf("duration cannot be empty")
	}
	if strings.HasSuffix(s, "d") {
		num := strings.TrimSuffix(s, "d")
		days, err := strconv.ParseInt(num, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("invalid day duration %q: %w", raw, err)
		}
		if days < 0 {
			return 0, fmt.Errorf("duration cannot be negative: %q", raw)
		}
		if days > math.MaxInt64/int64(24*time.Hour) {
			return 0, fmt.Errorf("duration overflows int64: %q", raw)
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("invalid duration %q: %w", raw, err)
	}
	if d < 0 {
		return 0, fmt.Errorf("duration cannot be negative: %q", raw)
	}
	return d, nil
}

// ClassifySensitivePort returns the highest sensitive port tier and matching ports covered by (proto, fromPort..toPort).
func ClassifySensitivePort(proto string, fromPort, toPort int) (PortTier, []int) {
	return DefaultPortPolicy().Classify(proto, fromPort, toPort)
}
