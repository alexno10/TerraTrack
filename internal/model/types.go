package model

import (
	"fmt"
	"strings"
)

// Layer identifies which of the four assurance layers produced a record.
type Layer string

const (
	LayerDeclared Layer = "declared"
	LayerState    Layer = "state"
	LayerLive     Layer = "live"
	LayerRuntime  Layer = "runtime"
)

// Severity classifies finding risk level and --fail-on thresholds.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
	SeverityNone     Severity = "none"
)

func ParseSeverity(s string) (Severity, error) {
	switch Severity(strings.ToLower(strings.TrimSpace(s))) {
	case SeverityCritical:
		return SeverityCritical, nil
	case SeverityHigh:
		return SeverityHigh, nil
	case SeverityMedium:
		return SeverityMedium, nil
	case SeverityLow:
		return SeverityLow, nil
	case SeverityInfo:
		return SeverityInfo, nil
	case SeverityNone:
		return SeverityNone, nil
	default:
		return "", fmt.Errorf("invalid severity %q (expected critical, high, medium, low, info, or none)", s)
	}
}

func (s Severity) Rank() int {
	switch s {
	case SeverityCritical:
		return 5
	case SeverityHigh:
		return 4
	case SeverityMedium:
		return 3
	case SeverityLow:
		return 2
	case SeverityInfo:
		return 1
	default:
		return 0
	}
}

// VerificationStatus records how strongly a finding is backed by evidence.
type VerificationStatus string

const (
	VerificationConfirmed   VerificationStatus = "confirmed"
	VerificationInferred    VerificationStatus = "inferred"
	VerificationNotVerified VerificationStatus = "not_verified"
)

// CheckStatus records the execution status of a rule or collector.
type CheckStatus string

const (
	CheckCompleted     CheckStatus = "completed"
	CheckSkipped       CheckStatus = "skipped"
	CheckNotApplicable CheckStatus = "not-applicable"
	CheckFailed        CheckStatus = "failed"
)

// CLI exit codes in precedence order: 2 > 3 > 4 > 1 > 0.
const (
	ExitClean               = 0
	ExitPolicyFailed        = 1
	ExitInvalidInput        = 2
	ExitOperationalError    = 3
	ExitAssuranceIncomplete = 4
)

type ExitInputs struct {
	InvalidInput           bool
	OperationalError       bool
	HasFailedRequiredCheck bool
	Findings               []Finding
	FailOn                 Severity
}

// ResolveExitCode applies spec precedence (2 > 3 > 4 > 1 > 0).
func ResolveExitCode(in ExitInputs) int {
	if in.InvalidInput {
		return ExitInvalidInput
	}
	if in.OperationalError {
		return ExitOperationalError
	}
	if in.HasFailedRequiredCheck {
		return ExitAssuranceIncomplete
	}
	if in.FailOn != "" && in.FailOn != SeverityNone {
		threshold := in.FailOn.Rank()
		if threshold > 0 {
			for _, f := range in.Findings {
				if f.Severity.Rank() >= threshold {
					return ExitPolicyFailed
				}
			}
		}
	}
	return ExitClean
}
