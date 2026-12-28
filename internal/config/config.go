package config

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/alexno10/TerraTrack/internal/model"
)

const (
	DefaultFileName  = ".terratrack.yaml"
	FallbackFileName = ".terratrack.yml"
)

var validRuleIDs = map[string]struct{}{
	"TT-DRIFT-001": {},
	"TT-DRIFT-002": {},
	"TT-DRIFT-003": {},
	"TT-NET-001":   {},
	"TT-NET-002":   {},
	"TT-NET-003":   {},
	"TT-NET-004":   {},
	"TT-OBS-001":   {},
}

// Config represents a parsed and validated .terratrack.yaml configuration file.
type Config struct {
	Version        int                  `yaml:"version"`
	Severity       SeverityConfig       `yaml:"severity"`
	SensitivePorts SensitivePortsConfig `yaml:"sensitive_ports"`
	Suppressions   []Suppression        `yaml:"suppressions"`
	SourcePath     string               `yaml:"-"`
}

// SeverityConfig configures policy failure thresholds and per-rule severity overrides.
type SeverityConfig struct {
	FailOn    string            `yaml:"fail_on"`
	Overrides map[string]string `yaml:"overrides"`
}

// SensitivePortsConfig customizes the Tier 1 and Tier 2 sensitive port policy.
type SensitivePortsConfig struct {
	Mode    string `yaml:"mode"`
	Tier1   []int  `yaml:"tier1"`
	Tier2   []int  `yaml:"tier2"`
	Exclude []int  `yaml:"exclude"`
}

// Suppression defines a time-bounded finding suppression entry.
type Suppression struct {
	RuleID    string    `yaml:"rule_id"`
	Resource  string    `yaml:"resource"`
	Reason    string    `yaml:"reason"`
	Expires   string    `yaml:"expires"`
	ExpiresAt time.Time `yaml:"-"`
}

type rawConfig struct {
	Version        *int                 `yaml:"version"`
	Severity       SeverityConfig       `yaml:"severity"`
	SensitivePorts SensitivePortsConfig `yaml:"sensitive_ports"`
	Suppressions   []Suppression        `yaml:"suppressions"`
}

// Discover checks dir for .terratrack.yaml, falling back to .terratrack.yml.
func Discover(dir string) (string, bool) {
	for _, name := range []string{DefaultFileName, FallbackFileName} {
		candidate := filepath.Join(dir, name)
		info, err := os.Stat(candidate)
		if err == nil && !info.IsDir() {
			return candidate, true
		}
	}
	return "", false
}

// LoadFile reads, parses, and validates a TerraTrack YAML config file from path.
func LoadFile(filePath string) (*Config, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return nil, fmt.Errorf("open config %s: %w", filePath, err)
	}
	defer f.Close()

	cfg, err := Parse(f)
	if err != nil {
		return nil, fmt.Errorf("load config %s: %w", filePath, err)
	}
	cfg.SourcePath = filePath
	return cfg, nil
}

// Parse strictly decodes and validates a TerraTrack YAML configuration from r.
// An empty YAML document returns a default version 1 configuration.
func Parse(r io.Reader) (*Config, error) {
	if r == nil {
		return nil, fmt.Errorf("config reader is nil")
	}

	dec := yaml.NewDecoder(r)
	dec.KnownFields(true)

	var raw rawConfig
	if err := dec.Decode(&raw); err != nil {
		if errors.Is(err, io.EOF) {
			return &Config{Version: 1}, nil
		}
		return nil, fmt.Errorf("parse config yaml: %w", err)
	}

	var trailing any
	if err := dec.Decode(&trailing); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parse trailing config yaml: %w", err)
	} else if err == nil && trailing != nil {
		return nil, fmt.Errorf("config must contain a single YAML document")
	}

	version := 1
	if raw.Version != nil {
		if *raw.Version != 1 {
			return nil, fmt.Errorf("unsupported config version %d (expected 1)", *raw.Version)
		}
		version = *raw.Version
	}

	cfg := &Config{
		Version:        version,
		Severity:       raw.Severity,
		SensitivePorts: raw.SensitivePorts,
		Suppressions:   raw.Suppressions,
	}
	if err := cfg.validateAndNormalize(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func (c *Config) validateAndNormalize() error {
	if c.Version != 1 {
		return fmt.Errorf("unsupported config version %d (expected 1)", c.Version)
	}

	if failOn := strings.TrimSpace(c.Severity.FailOn); failOn != "" {
		sev, err := model.ParseSeverity(failOn)
		if err != nil {
			return fmt.Errorf("invalid severity.fail_on: %w", err)
		}
		c.Severity.FailOn = string(sev)
	} else {
		c.Severity.FailOn = ""
	}

	if len(c.Severity.Overrides) > 0 {
		normalized := make(map[string]string, len(c.Severity.Overrides))
		for ruleID, rawSev := range c.Severity.Overrides {
			if !isValidRuleID(ruleID) {
				return fmt.Errorf("invalid severity.overrides rule_id %q (unknown TerraTrack rule ID)", ruleID)
			}
			sev, err := model.ParseSeverity(rawSev)
			if err != nil || sev == model.SeverityNone {
				return fmt.Errorf("invalid severity.overrides[%q] %q (expected critical, high, medium, low, or info)", ruleID, rawSev)
			}
			normalized[ruleID] = string(sev)
		}
		c.Severity.Overrides = normalized
	}

	if _, err := model.NewPortPolicy(
		c.SensitivePorts.Mode,
		c.SensitivePorts.Tier1,
		c.SensitivePorts.Tier2,
		c.SensitivePorts.Exclude,
	); err != nil {
		return err
	}

	for i := range c.Suppressions {
		s := &c.Suppressions[i]
		s.RuleID = strings.TrimSpace(s.RuleID)
		if s.RuleID == "" {
			return fmt.Errorf("suppressions[%d].rule_id is required", i)
		}
		if !isValidRuleID(s.RuleID) {
			return fmt.Errorf("suppressions[%d].rule_id %q is not a valid TerraTrack rule ID", i, s.RuleID)
		}

		s.Resource = strings.TrimSpace(s.Resource)
		if s.Resource == "" {
			return fmt.Errorf("suppressions[%d].resource is required", i)
		}
		if _, err := path.Match(s.Resource, ""); err != nil {
			return fmt.Errorf("suppressions[%d].resource %q has invalid glob syntax: %w", i, s.Resource, err)
		}

		s.Reason = strings.TrimSpace(s.Reason)
		if s.Reason == "" {
			return fmt.Errorf("suppressions[%d].reason is required", i)
		}

		s.Expires = strings.TrimSpace(s.Expires)
		if s.Expires == "" {
			return fmt.Errorf("suppressions[%d].expires is required", i)
		}
		expAt, err := parseExpiry(s.Expires)
		if err != nil {
			return fmt.Errorf("suppressions[%d].expires: %w", i, err)
		}
		s.ExpiresAt = expAt
	}

	return nil
}

// PortPolicy builds the active sensitive port policy from the config.
func (c *Config) PortPolicy() (model.PortPolicy, error) {
	if c == nil {
		return model.DefaultPortPolicy(), nil
	}
	return model.NewPortPolicy(
		c.SensitivePorts.Mode,
		c.SensitivePorts.Tier1,
		c.SensitivePorts.Tier2,
		c.SensitivePorts.Exclude,
	)
}

// FailOnSeverity returns the configured severity threshold, if set.
func (c *Config) FailOnSeverity() (model.Severity, bool) {
	if c == nil {
		return "", false
	}
	raw := strings.TrimSpace(c.Severity.FailOn)
	if raw == "" {
		return "", false
	}
	sev, err := model.ParseSeverity(raw)
	if err != nil {
		return "", false
	}
	return sev, true
}

// OverrideSeverity returns the overridden severity for ruleID, if configured.
func (c *Config) OverrideSeverity(ruleID string) (model.Severity, bool) {
	if c == nil || len(c.Severity.Overrides) == 0 {
		return "", false
	}
	raw, ok := c.Severity.Overrides[ruleID]
	if !ok {
		return "", false
	}
	sev, err := model.ParseSeverity(raw)
	if err != nil || sev == model.SeverityNone {
		return "", false
	}
	return sev, true
}

// MatchResourcePattern reports whether pattern matches ref.TerraformAddress or ref.CloudID
// by exact equality or path.Match globbing.
func MatchResourcePattern(pattern string, ref model.ResourceRef) bool {
	p := strings.TrimSpace(pattern)
	if p == "" {
		return false
	}
	for _, candidate := range []string{
		strings.TrimSpace(ref.TerraformAddress),
		strings.TrimSpace(ref.CloudID),
	} {
		if candidate == "" {
			continue
		}
		if p == candidate {
			return true
		}
		if matched, err := path.Match(p, candidate); err == nil && matched {
			return true
		}
	}
	return false
}

// ApplySuppressions partitions findings into active and suppressed sets based on non-expired
// config suppressions at now, returning deterministic warnings for expired suppression entries.
func (c *Config) ApplySuppressions(findings []model.Finding, now time.Time) (active []model.Finding, suppressed []model.SuppressedFinding, warnings []string) {
	if c == nil || len(c.Suppressions) == 0 {
		active = make([]model.Finding, len(findings))
		for i, f := range findings {
			active[i] = cloneFinding(f)
		}
		return active, nil, nil
	}

	if now.IsZero() {
		now = time.Now().UTC()
	}

	activeSuppressions := make([]Suppression, 0, len(c.Suppressions))
	for _, s := range c.Suppressions {
		expAt := s.ExpiresAt
		if expAt.IsZero() && strings.TrimSpace(s.Expires) != "" {
			if parsed, err := parseExpiry(s.Expires); err == nil {
				expAt = parsed
			}
		}
		if now.After(expAt) {
			warnings = append(warnings, fmt.Sprintf(
				"expired suppression for %s on %s (expired %s): %s",
				s.RuleID, s.Resource, s.Expires, s.Reason,
			))
			continue
		}
		activeSuppressions = append(activeSuppressions, s)
	}
	slices.Sort(warnings)

	active = make([]model.Finding, 0, len(findings))
	for _, f := range findings {
		var matched *Suppression
		for i := range activeSuppressions {
			s := &activeSuppressions[i]
			if s.RuleID == f.ID && MatchResourcePattern(s.Resource, f.Resource) {
				matched = s
				break
			}
		}
		if matched != nil {
			suppressed = append(suppressed, model.SuppressedFinding{
				Finding: cloneFinding(f),
				RuleID:  matched.RuleID,
				Pattern: matched.Resource,
				Reason:  matched.Reason,
				Expires: matched.Expires,
			})
			continue
		}
		active = append(active, cloneFinding(f))
	}

	return active, suppressed, warnings
}

func isValidRuleID(id string) bool {
	_, ok := validRuleIDs[id]
	return ok
}

func parseExpiry(raw string) (time.Time, error) {
	s := strings.TrimSpace(raw)
	if len(s) == len(time.DateOnly) {
		if d, err := time.Parse(time.DateOnly, s); err == nil {
			return time.Date(d.Year(), d.Month(), d.Day(), 23, 59, 59, 0, time.UTC), nil
		}
	}
	if ts, err := time.Parse(time.RFC3339, s); err == nil {
		return ts.UTC(), nil
	}
	return time.Time{}, fmt.Errorf("invalid expiry %q (expected YYYY-MM-DD or RFC3339 timestamp)", raw)
}

func cloneFinding(f model.Finding) model.Finding {
	if f.Supersedes != nil {
		f.Supersedes = slices.Clone(f.Supersedes)
	}
	if f.RelatedFindings != nil {
		f.RelatedFindings = slices.Clone(f.RelatedFindings)
	}
	return f
}
