package config_test

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/alexno10/TerraTrack/internal/config"
	"github.com/alexno10/TerraTrack/internal/model"
)

func TestParseDefaultsAndEmpty(t *testing.T) {
	cases := []struct {
		name string
		yaml string
	}{
		{name: "empty", yaml: ""},
		{name: "whitespace_and_comments", yaml: "\n# comment only\n   \n"},
		{name: "doc_marker_only", yaml: "---\n# empty doc\n"},
		{name: "omitted_version", yaml: "severity:\n  fail_on: medium\n"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := config.Parse(strings.NewReader(tc.yaml))
			if err != nil {
				t.Fatalf("Parse(%s): %v", tc.name, err)
			}
			if cfg.Version != 1 {
				t.Fatalf("Version = %d, want 1", cfg.Version)
			}
			pol, err := cfg.PortPolicy()
			if err != nil {
				t.Fatalf("PortPolicy: %v", err)
			}
			def := model.DefaultPortPolicy()
			if !slices.Equal(pol.Tier1, def.Tier1) || !slices.Equal(pol.Tier2, def.Tier2) {
				t.Fatalf("expected default port policy, got %+v vs %+v", pol, def)
			}
		})
	}
}

func TestParseFullValidConfig(t *testing.T) {
	raw := `
version: 1
severity:
  fail_on: HIGH
  overrides:
    TT-NET-002: Medium
    TT-OBS-001: low
sensitive_ports:
  mode: merge
  tier1: [8443]
  tier2: [8080]
  exclude: [21]
suppressions:
  - rule_id: TT-NET-001
    resource: aws_db_instance.legacy
    reason: Planned migration to private subnet
    expires: 2026-12-31
  - rule_id: TT-NET-002
    resource: "module.dev.*"
    reason: Dev sandbox rule
    expires: "2026-06-15T14:30:00+02:00"
  - rule_id: TT-DRIFT-002
    resource: sg-0123456789abcdef0
    reason: Temporary incident access
    expires: 2026-07-01T10:00:00Z
`
	cfg, err := config.Parse(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	if cfg.Version != 1 {
		t.Fatalf("Version = %d, want 1", cfg.Version)
	}
	failOn, ok := cfg.FailOnSeverity()
	if !ok || failOn != model.SeverityHigh {
		t.Fatalf("FailOnSeverity() = (%q, %v), want (high, true)", failOn, ok)
	}

	if sev, ok := cfg.OverrideSeverity("TT-NET-002"); !ok || sev != model.SeverityMedium {
		t.Fatalf("OverrideSeverity(TT-NET-002) = (%q, %v), want (medium, true)", sev, ok)
	}
	if sev, ok := cfg.OverrideSeverity("TT-OBS-001"); !ok || sev != model.SeverityLow {
		t.Fatalf("OverrideSeverity(TT-OBS-001) = (%q, %v), want (low, true)", sev, ok)
	}
	if _, ok := cfg.OverrideSeverity("TT-NET-001"); ok {
		t.Fatalf("expected no override for TT-NET-001")
	}

	pol, err := cfg.PortPolicy()
	if err != nil {
		t.Fatalf("PortPolicy: %v", err)
	}
	if !slices.Contains(pol.Tier1, 8443) || !slices.Contains(pol.Tier1, 5432) {
		t.Fatalf("expected merged tier1 to contain 8443 and 5432, got %v", pol.Tier1)
	}
	if !slices.Contains(pol.Tier2, 8080) || slices.Contains(pol.Tier2, 21) {
		t.Fatalf("expected merged tier2 to contain 8080 and exclude 21, got %v", pol.Tier2)
	}

	if len(cfg.Suppressions) != 3 {
		t.Fatalf("len(Suppressions) = %d, want 3", len(cfg.Suppressions))
	}
	wantDateExp := time.Date(2026, 12, 31, 23, 59, 59, 0, time.UTC)
	if !cfg.Suppressions[0].ExpiresAt.Equal(wantDateExp) {
		t.Fatalf("Suppressions[0].ExpiresAt = %s, want %s", cfg.Suppressions[0].ExpiresAt, wantDateExp)
	}
	wantOffsetExp := time.Date(2026, 6, 15, 12, 30, 0, 0, time.UTC)
	if !cfg.Suppressions[1].ExpiresAt.Equal(wantOffsetExp) {
		t.Fatalf("Suppressions[1].ExpiresAt = %s, want %s", cfg.Suppressions[1].ExpiresAt, wantOffsetExp)
	}
	wantUTCExp := time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC)
	if !cfg.Suppressions[2].ExpiresAt.Equal(wantUTCExp) {
		t.Fatalf("Suppressions[2].ExpiresAt = %s, want %s", cfg.Suppressions[2].ExpiresAt, wantUTCExp)
	}
}

func TestParseValidationErrors(t *testing.T) {
	if _, err := config.Parse(nil); err == nil {
		t.Fatal("expected error for nil reader")
	}

	cases := []struct {
		name string
		yaml string
	}{
		{name: "version_zero", yaml: "version: 0\n"},
		{name: "version_two", yaml: "version: 2\n"},
		{name: "version_negative", yaml: "version: -1\n"},
		{name: "unknown_top_key", yaml: "version: 1\nunknown_key: true\n"},
		{name: "unknown_nested_key", yaml: "version: 1\nseverity:\n  failon: high\n"},
		{name: "unknown_suppression_key", yaml: "suppressions:\n  - rule_id: TT-NET-001\n    resource: a\n    reason: b\n    expires: 2026-12-31\n    extra: 1\n"},
		{name: "multiple_documents", yaml: "version: 1\n---\nversion: 1\n"},
		{name: "invalid_fail_on", yaml: "severity:\n  fail_on: severe\n"},
		{name: "override_unknown_rule", yaml: "severity:\n  overrides:\n    TT-NET-999: high\n"},
		{name: "override_lowercase_rule", yaml: "severity:\n  overrides:\n    tt-net-001: high\n"},
		{name: "override_none_rejected", yaml: "severity:\n  overrides:\n    TT-NET-001: none\n"},
		{name: "override_bad_severity", yaml: "severity:\n  overrides:\n    TT-NET-001: urgent\n"},
		{name: "invalid_ports_mode", yaml: "sensitive_ports:\n  mode: append\n"},
		{name: "port_zero", yaml: "sensitive_ports:\n  tier1: [0]\n"},
		{name: "port_too_high", yaml: "sensitive_ports:\n  tier2: [65536]\n"},
		{name: "port_negative_exclude", yaml: "sensitive_ports:\n  exclude: [-1]\n"},
		{name: "suppression_missing_rule_id", yaml: "suppressions:\n  - resource: aws_db_instance.a\n    reason: ok\n    expires: 2026-12-31\n"},
		{name: "suppression_unknown_rule_id", yaml: "suppressions:\n  - rule_id: TT-FAKE-001\n    resource: aws_db_instance.a\n    reason: ok\n    expires: 2026-12-31\n"},
		{name: "suppression_missing_resource", yaml: "suppressions:\n  - rule_id: TT-NET-001\n    reason: ok\n    expires: 2026-12-31\n"},
		{name: "suppression_bad_glob", yaml: "suppressions:\n  - rule_id: TT-NET-001\n    resource: 'aws_instance.web['\n    reason: ok\n    expires: 2026-12-31\n"},
		{name: "suppression_missing_reason", yaml: "suppressions:\n  - rule_id: TT-NET-001\n    resource: aws_db_instance.a\n    expires: 2026-12-31\n"},
		{name: "suppression_missing_expires", yaml: "suppressions:\n  - rule_id: TT-NET-001\n    resource: aws_db_instance.a\n    reason: ok\n"},
		{name: "suppression_bad_date", yaml: "suppressions:\n  - rule_id: TT-NET-001\n    resource: aws_db_instance.a\n    reason: ok\n    expires: 2026-02-30\n"},
		{name: "suppression_bad_expiry_text", yaml: "suppressions:\n  - rule_id: TT-NET-001\n    resource: aws_db_instance.a\n    reason: ok\n    expires: next-month\n"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := config.Parse(strings.NewReader(tc.yaml)); err == nil {
				t.Fatalf("expected error for case %s, got nil", tc.name)
			}
		})
	}
}

func TestLoadFileAndDiscover(t *testing.T) {
	dir := t.TempDir()

	if p, ok := config.Discover(dir); ok || p != "" {
		t.Fatalf("Discover(empty) = (%q, %v), want (\"\", false)", p, ok)
	}

	// Directory named .terratrack.yaml must be ignored.
	yamlDir := filepath.Join(dir, config.DefaultFileName)
	if err := os.Mkdir(yamlDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if p, ok := config.Discover(dir); ok || p != "" {
		t.Fatalf("Discover(dir named .terratrack.yaml) = (%q, %v), want (\"\", false)", p, ok)
	}
	if err := os.Remove(yamlDir); err != nil {
		t.Fatal(err)
	}

	ymlPath := filepath.Join(dir, config.FallbackFileName)
	if err := os.WriteFile(ymlPath, []byte("version: 1\nseverity:\n  fail_on: low\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if p, ok := config.Discover(dir); !ok || p != ymlPath {
		t.Fatalf("Discover(yml only) = (%q, %v), want (%q, true)", p, ok, ymlPath)
	}

	yamlPath := filepath.Join(dir, config.DefaultFileName)
	if err := os.WriteFile(yamlPath, []byte("version: 1\nseverity:\n  fail_on: critical\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if p, ok := config.Discover(dir); !ok || p != yamlPath {
		t.Fatalf("Discover(both) = (%q, %v), want (%q, true)", p, ok, yamlPath)
	}

	cfg, err := config.LoadFile(yamlPath)
	if err != nil {
		t.Fatalf("LoadFile: %v", err)
	}
	if cfg.SourcePath != yamlPath {
		t.Fatalf("SourcePath = %q, want %q", cfg.SourcePath, yamlPath)
	}
	if sev, ok := cfg.FailOnSeverity(); !ok || sev != model.SeverityCritical {
		t.Fatalf("FailOnSeverity = (%q, %v), want (critical, true)", sev, ok)
	}

	_, err = config.LoadFile(filepath.Join(dir, "missing.yaml"))
	if err == nil || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected wrapped ErrNotExist, got %v", err)
	}
}

func TestConfigHelpersAndNilSafety(t *testing.T) {
	var nilCfg *config.Config

	pol, err := nilCfg.PortPolicy()
	if err != nil {
		t.Fatalf("nil.PortPolicy: %v", err)
	}
	def := model.DefaultPortPolicy()
	if !slices.Equal(pol.Tier1, def.Tier1) || !slices.Equal(pol.Tier2, def.Tier2) {
		t.Fatalf("nil.PortPolicy mismatch: %+v vs %+v", pol, def)
	}
	if _, ok := nilCfg.FailOnSeverity(); ok {
		t.Fatal("expected nil.FailOnSeverity() == false")
	}
	if _, ok := nilCfg.OverrideSeverity("TT-NET-001"); ok {
		t.Fatal("expected nil.OverrideSeverity() == false")
	}

	input := []model.Finding{
		{ID: "TT-NET-001", Supersedes: []string{"TT-NET-002"}},
	}
	active, suppressed, warnings := nilCfg.ApplySuppressions(input, time.Now())
	if len(active) != 1 || len(suppressed) != 0 || len(warnings) != 0 {
		t.Fatalf("unexpected nil ApplySuppressions result: active=%d suppressed=%d warnings=%d", len(active), len(suppressed), len(warnings))
	}
	active[0].Supersedes[0] = "MUTATED"
	if input[0].Supersedes[0] != "TT-NET-002" {
		t.Fatal("expected nil ApplySuppressions not to alias input Supersedes slice")
	}

	cfgNone, err := config.Parse(strings.NewReader("severity:\n  fail_on: none\nsensitive_ports:\n  mode: replace\n  tier1: [9443]\n"))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if sev, ok := cfgNone.FailOnSeverity(); !ok || sev != model.SeverityNone {
		t.Fatalf("FailOnSeverity(none) = (%q, %v), want (none, true)", sev, ok)
	}
	repPol, err := cfgNone.PortPolicy()
	if err != nil {
		t.Fatalf("PortPolicy(replace): %v", err)
	}
	if !slices.Equal(repPol.Tier1, []int{9443}) || len(repPol.Tier2) != 0 {
		t.Fatalf("unexpected replace policy: %+v", repPol)
	}
}

func TestMatchResourcePattern(t *testing.T) {
	cases := []struct {
		name    string
		pattern string
		ref     model.ResourceRef
		want    bool
	}{
		{
			name:    "exact_terraform_address",
			pattern: "aws_db_instance.primary",
			ref:     model.ResourceRef{TerraformAddress: "aws_db_instance.primary", CloudID: "db-1"},
			want:    true,
		},
		{
			name:    "exact_indexed_terraform_address",
			pattern: `aws_instance.web[0]`,
			ref:     model.ResourceRef{TerraformAddress: `aws_instance.web[0]`},
			want:    true,
		},
		{
			name:    "exact_for_each_terraform_address",
			pattern: `aws_instance.web["us-east-1a"]`,
			ref:     model.ResourceRef{TerraformAddress: `aws_instance.web["us-east-1a"]`},
			want:    true,
		},
		{
			name:    "exact_cloud_id",
			pattern: "sg-0123456789abcdef0",
			ref:     model.ResourceRef{TerraformAddress: "aws_security_group.web", CloudID: "sg-0123456789abcdef0"},
			want:    true,
		},
		{
			name:    "glob_terraform_address",
			pattern: "module.dev.*",
			ref:     model.ResourceRef{TerraformAddress: "module.dev.aws_security_group.web"},
			want:    true,
		},
		{
			name:    "glob_cloud_id",
			pattern: "sg-0123*",
			ref:     model.ResourceRef{CloudID: "sg-0123456789abcdef0"},
			want:    true,
		},
		{
			name:    "non_matching",
			pattern: "aws_db_instance.prod*",
			ref:     model.ResourceRef{TerraformAddress: "aws_db_instance.dev", CloudID: "db-dev"},
			want:    false,
		},
		{
			name:    "empty_ref_does_not_match_wildcard",
			pattern: "*",
			ref:     model.ResourceRef{},
			want:    false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := config.MatchResourcePattern(tc.pattern, tc.ref); got != tc.want {
				t.Fatalf("MatchResourcePattern(%q, %+v) = %v, want %v", tc.pattern, tc.ref, got, tc.want)
			}
		})
	}
}

func TestApplySuppressions(t *testing.T) {
	raw := `
version: 1
suppressions:
  - rule_id: TT-NET-001
    resource: aws_db_instance.foo
    reason: Expired migration exception
    expires: 2026-01-01
  - rule_id: TT-NET-002
    resource: "module.dev.*"
    reason: Dev sandbox acceptable risk
    expires: 2026-06-01
  - rule_id: TT-DRIFT-002
    resource: sg-012345
    reason: Live hotfix tracking ticket SEC-42
    expires: 2026-06-01T12:00:00Z
  - rule_id: TT-OBS-001
    resource: vpc-old
    reason: Old VPC pending retirement
    expires: 2025-12-15
`
	cfg, err := config.Parse(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	findings := []model.Finding{
		{
			ID:       "TT-NET-001",
			Title:    "Exposed RDS",
			Severity: model.SeverityCritical,
			Resource: model.ResourceRef{TerraformAddress: "aws_db_instance.foo", CloudID: "db-foo"},
		},
		{
			ID:              "TT-NET-002",
			Title:           "Mitigated SG",
			Severity:        model.SeverityLow,
			RelatedFindings: []string{"TT-DRIFT-001"},
			Resource:        model.ResourceRef{TerraformAddress: "module.dev.aws_security_group.app", CloudID: "sg-dev"},
		},
		{
			ID:       "TT-DRIFT-002",
			Title:    "Shadow rule",
			Severity: model.SeverityHigh,
			Resource: model.ResourceRef{CloudID: "sg-012345"},
		},
		{
			ID:       "TT-NET-001",
			Title:    "Wrong rule ID for dev suppression",
			Severity: model.SeverityHigh,
			Resource: model.ResourceRef{TerraformAddress: "module.dev.aws_security_group.app"},
		},
	}

	// Evaluate at exact RFC3339 boundary 2026-06-01T12:00:00Z:
	// - TT-NET-001 (2026-01-01) is expired -> must NOT suppress, emits warning.
	// - TT-OBS-001 (2025-12-15) is expired -> emits warning even with no matching finding.
	// - TT-NET-002 (2026-06-01 -> 23:59:59Z) is active -> suppresses module.dev finding.
	// - TT-DRIFT-002 (2026-06-01T12:00:00Z) is active at exact boundary -> suppresses sg-012345 finding.
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	active, suppressed, warnings := cfg.ApplySuppressions(findings, now)

	if len(active) != 2 {
		t.Fatalf("len(active) = %d, want 2 (%+v)", len(active), active)
	}
	if active[0].ID != "TT-NET-001" || active[0].Resource.TerraformAddress != "aws_db_instance.foo" {
		t.Fatalf("expected expired TT-NET-001 finding to stay active, got %+v", active[0])
	}
	if active[1].ID != "TT-NET-001" || active[1].Resource.TerraformAddress != "module.dev.aws_security_group.app" {
		t.Fatalf("expected rule-mismatched finding to stay active, got %+v", active[1])
	}

	if len(suppressed) != 2 {
		t.Fatalf("len(suppressed) = %d, want 2 (%+v)", len(suppressed), suppressed)
	}
	if suppressed[0].RuleID != "TT-NET-002" || suppressed[0].Pattern != "module.dev.*" || suppressed[0].Expires != "2026-06-01" || suppressed[0].Reason != "Dev sandbox acceptable risk" {
		t.Fatalf("unexpected suppressed[0]: %+v", suppressed[0])
	}
	if suppressed[1].RuleID != "TT-DRIFT-002" || suppressed[1].Pattern != "sg-012345" || suppressed[1].Expires != "2026-06-01T12:00:00Z" {
		t.Fatalf("unexpected suppressed[1]: %+v", suppressed[1])
	}

	wantWarnings := []string{
		"expired suppression for TT-NET-001 on aws_db_instance.foo (expired 2026-01-01): Expired migration exception",
		"expired suppression for TT-OBS-001 on vpc-old (expired 2025-12-15): Old VPC pending retirement",
	}
	if !slices.Equal(warnings, wantWarnings) {
		t.Fatalf("warnings = %q, want %q", warnings, wantWarnings)
	}

	// Ensure caller nested slices are not aliased.
	suppressed[0].Finding.RelatedFindings[0] = "MUTATED"
	if findings[1].RelatedFindings[0] != "TT-DRIFT-001" {
		t.Fatal("expected ApplySuppressions not to mutate caller finding slices")
	}

	// One second after RFC3339 expiry, TT-DRIFT-002 expires while date-only 2026-06-01 (23:59:59Z) stays active.
	later := time.Date(2026, 6, 1, 12, 0, 1, 0, time.UTC)
	activeLater, suppressedLater, warningsLater := cfg.ApplySuppressions(findings, later)
	if len(activeLater) != 3 || len(suppressedLater) != 1 || len(warningsLater) != 3 {
		t.Fatalf("at 12:00:01Z: active=%d suppressed=%d warnings=%d, want 3/1/3", len(activeLater), len(suppressedLater), len(warningsLater))
	}

	// At 2026-06-01T23:59:59Z, date-only 2026-06-01 is still active; at 2026-06-02T00:00:00Z it expires.
	endOfDay := time.Date(2026, 6, 1, 23, 59, 59, 0, time.UTC)
	_, suppEOD, _ := cfg.ApplySuppressions(findings, endOfDay)
	if len(suppEOD) != 1 {
		t.Fatalf("expected date-only suppression active at 23:59:59Z, got %d suppressed", len(suppEOD))
	}
	nextDay := time.Date(2026, 6, 2, 0, 0, 0, 0, time.UTC)
	activeNext, suppNext, warnNext := cfg.ApplySuppressions(findings, nextDay)
	if len(activeNext) != 4 || len(suppNext) != 0 || len(warnNext) != 4 {
		t.Fatalf("at next day: active=%d suppressed=%d warnings=%d, want 4/0/4", len(activeNext), len(suppNext), len(warnNext))
	}
}
