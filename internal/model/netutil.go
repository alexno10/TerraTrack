package model

import (
	"fmt"
	"math"
	"net/netip"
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
	p := NormalizeProtocol(proto)
	if p == "all" {
		return Tier1, append([]int(nil), tier1Ports...)
	}
	if p != "tcp" && p != "udp" {
		return TierNone, nil
	}
	if fromPort > toPort {
		return TierNone, nil
	}
	if fromPort <= 0 && toPort >= 65535 {
		return Tier1, append([]int(nil), tier1Ports...)
	}

	var matchedTier1 []int
	for _, port := range tier1Ports {
		if fromPort <= port && port <= toPort {
			matchedTier1 = append(matchedTier1, port)
		}
	}
	if len(matchedTier1) > 0 {
		return Tier1, matchedTier1
	}

	var matchedTier2 []int
	for _, port := range tier2Ports {
		if fromPort <= port && port <= toPort {
			matchedTier2 = append(matchedTier2, port)
		}
	}
	if len(matchedTier2) > 0 {
		return Tier2, matchedTier2
	}
	return TierNone, nil
}
