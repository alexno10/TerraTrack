package model

import (
	"cmp"
	"slices"
)

type Report struct {
	SchemaVersion      string              `json:"schema_version"`
	Tool               ToolInfo            `json:"tool"`
	Timestamp          string              `json:"timestamp,omitempty"`
	Mode               string              `json:"mode"`
	Inputs             InputsMeta          `json:"inputs"`
	Summary            Summary             `json:"summary"`
	Checks             []CheckResult       `json:"checks"`
	Findings           []Finding           `json:"findings"`
	SuppressedFindings []SuppressedFinding `json:"suppressed_findings,omitempty"`
	Warnings           []string            `json:"warnings,omitempty"`
}

type ToolInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type InputsMeta struct {
	Plan            string      `json:"plan,omitempty"`
	State           string      `json:"state,omitempty"`
	StateSource     string      `json:"state_source,omitempty"`
	Config          string      `json:"config,omitempty"`
	LiveAWS         LiveAWSMeta `json:"live_aws"`
	RuntimeEvidence RuntimeMeta `json:"runtime_evidence"`
}

type LiveAWSMeta struct {
	Enabled   bool   `json:"enabled"`
	Region    string `json:"region,omitempty"`
	AccountID string `json:"account_id,omitempty"`
}

type RuntimeMeta struct {
	Enabled     bool   `json:"enabled"`
	Source      string `json:"source,omitempty"`
	WindowHours int    `json:"window_hours,omitempty"`
}

type Summary struct {
	FindingsTotal   int                 `json:"findings_total"`
	SuppressedTotal int                 `json:"suppressed_total,omitempty"`
	BySeverity      SeveritySummary     `json:"by_severity"`
	ByVerification  VerificationSummary `json:"by_verification"`
	Checks          CheckSummary        `json:"checks"`
}

type SeveritySummary struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Info     int `json:"info"`
}

type VerificationSummary struct {
	Confirmed   int `json:"confirmed"`
	Inferred    int `json:"inferred"`
	NotVerified int `json:"not_verified"`
}

type CheckSummary struct {
	Completed     int `json:"completed"`
	Skipped       int `json:"skipped"`
	Failed        int `json:"failed"`
	NotApplicable int `json:"not_applicable"`
}

type CheckResult struct {
	ID      string      `json:"id"`
	Status  CheckStatus `json:"status"`
	Message string      `json:"message"`
}

type ResourceRef struct {
	TerraformAddress string `json:"terraform_address"`
	CloudID          string `json:"cloud_id"`
	Type             string `json:"type"`
}

type EvidenceBundle struct {
	Declared string `json:"declared,omitempty"`
	State    string `json:"state,omitempty"`
	Live     string `json:"live,omitempty"`
	Runtime  string `json:"runtime,omitempty"`
}

type Finding struct {
	ID                 string             `json:"id"`
	Title              string             `json:"title"`
	Severity           Severity           `json:"severity"`
	VerificationStatus VerificationStatus `json:"verification_status"`
	Supersedes         []string           `json:"supersedes"`
	RelatedFindings    []string           `json:"related_findings"`
	Resource           ResourceRef        `json:"resource"`
	Evidence           EvidenceBundle     `json:"evidence"`
	Remediation        string             `json:"remediation"`

	// Correlation fields used internally by the engine for deduplication and cross-linking.
	MatchWorkloadKey string `json:"-"`
	MatchSGKey       string `json:"-"`
	MatchRuleKey     string `json:"-"`
	MatchResourceKey string `json:"-"`
	MatchProtocol    string `json:"-"`
	MatchPort        int    `json:"-"`
}

// SuppressedFinding records a finding matched by an active .terratrack.yaml suppression entry.
type SuppressedFinding struct {
	Finding Finding `json:"finding"`
	RuleID  string  `json:"rule_id"`
	Pattern string  `json:"pattern"`
	Reason  string  `json:"reason"`
	Expires string  `json:"expires"`
}

// SortDeterministic canonicalizes slice initialization and ordering for byte-identical JSON output.
func (r *Report) SortDeterministic() {
	if r == nil {
		return
	}
	if r.Checks == nil {
		r.Checks = []CheckResult{}
	}
	if r.Findings == nil {
		r.Findings = []Finding{}
	}
	for i := range r.Findings {
		if r.Findings[i].Supersedes == nil {
			r.Findings[i].Supersedes = []string{}
		} else {
			slices.Sort(r.Findings[i].Supersedes)
		}
		if r.Findings[i].RelatedFindings == nil {
			r.Findings[i].RelatedFindings = []string{}
		} else {
			slices.Sort(r.Findings[i].RelatedFindings)
		}
	}
	for i := range r.SuppressedFindings {
		if r.SuppressedFindings[i].Finding.Supersedes == nil {
			r.SuppressedFindings[i].Finding.Supersedes = []string{}
		} else {
			slices.Sort(r.SuppressedFindings[i].Finding.Supersedes)
		}
		if r.SuppressedFindings[i].Finding.RelatedFindings == nil {
			r.SuppressedFindings[i].Finding.RelatedFindings = []string{}
		} else {
			slices.Sort(r.SuppressedFindings[i].Finding.RelatedFindings)
		}
	}

	slices.SortFunc(r.Checks, func(a, b CheckResult) int {
		return cmp.Compare(a.ID, b.ID)
	})

	slices.SortFunc(r.Findings, compareFindings)
	slices.SortFunc(r.SuppressedFindings, func(a, b SuppressedFinding) int {
		if c := compareFindings(a.Finding, b.Finding); c != 0 {
			return c
		}
		if c := cmp.Compare(a.RuleID, b.RuleID); c != 0 {
			return c
		}
		return cmp.Compare(a.Pattern, b.Pattern)
	})
	slices.Sort(r.Warnings)
}

func compareFindings(a, b Finding) int {
	if c := cmp.Compare(b.Severity.Rank(), a.Severity.Rank()); c != 0 {
		return c
	}
	if c := cmp.Compare(a.ID, b.ID); c != 0 {
		return c
	}
	if c := cmp.Compare(findingResourceSortKey(a.Resource), findingResourceSortKey(b.Resource)); c != 0 {
		return c
	}
	return cmp.Compare(a.Title, b.Title)
}

func findingResourceSortKey(ref ResourceRef) string {
	if ref.TerraformAddress != "" {
		return ref.TerraformAddress
	}
	return ref.CloudID
}
