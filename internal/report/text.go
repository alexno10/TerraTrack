package report

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/alexno10/TerraTrack/internal/model"
)

type TextOptions struct {
	Compact bool
	NoColor bool
}

// WriteText renders rep as deterministic human-readable terminal text or compact
// single-line-per-finding output without mutating rep.
func WriteText(w io.Writer, rep *model.Report, opts TextOptions) error {
	if w == nil {
		return fmt.Errorf("report writer is nil")
	}
	if rep == nil {
		return fmt.Errorf("report is nil")
	}

	out := cloneReport(rep)
	if out.SchemaVersion == "" {
		out.SchemaVersion = defaultSchemaVersion
	}
	out.SortDeterministic()

	st := newStyler(w, opts.NoColor)
	var b strings.Builder

	if opts.Compact {
		writeCompactText(&b, &out, st)
	} else {
		writeFullText(&b, &out, st)
	}

	_, err := io.WriteString(w, b.String())
	return err
}

// WriteDoctorText renders res as human-readable terminal text without mutating res.
func WriteDoctorText(w io.Writer, res *model.DoctorResult, noColor bool) error {
	if w == nil {
		return fmt.Errorf("report writer is nil")
	}
	if res == nil {
		return fmt.Errorf("doctor result is nil")
	}

	out := cloneDoctorResult(res)
	st := newStyler(w, noColor)
	var b strings.Builder

	fmt.Fprintf(&b, "%s\n", st.bold("TerraTrack Doctor"))
	fmt.Fprintf(&b, "  account_id: %s\n", valueOrDash(out.AccountID))
	fmt.Fprintf(&b, "  arn: %s\n", valueOrDash(out.ARN))
	fmt.Fprintf(&b, "  region: %s\n", valueOrDash(out.Region))

	var okCount, deniedCount, errCount int
	b.WriteString("\nProbes:\n")
	if len(out.Probes) == 0 {
		b.WriteString("  (none)\n")
	} else {
		for _, p := range out.Probes {
			switch p.Status {
			case "ok":
				okCount++
			case "access_denied":
				deniedCount++
			default:
				errCount++
			}
			label := st.probeStatus(p.Status)
			if p.Message != "" {
				fmt.Fprintf(&b, "  [%s] %s: %s\n", label, p.Action, singleLine(p.Message))
			} else {
				fmt.Fprintf(&b, "  [%s] %s\n", label, p.Action)
			}
		}
	}

	b.WriteString("\nSummary:\n")
	fmt.Fprintf(&b, "  ready: %t\n", out.AllOK)
	fmt.Fprintf(&b, "  access_denied: %t\n", out.HasAccessDenied)
	fmt.Fprintf(&b, "  probes: total=%d ok=%d access_denied=%d error=%d\n",
		len(out.Probes), okCount, deniedCount, errCount)

	_, err := io.WriteString(w, b.String())
	return err
}

func writeCompactText(b *strings.Builder, rep *model.Report, st styler) {
	if len(rep.Findings) == 0 {
		fmt.Fprintf(b, "0 findings (critical=%d high=%d medium=%d low=%d info=%d)\n",
			rep.Summary.BySeverity.Critical,
			rep.Summary.BySeverity.High,
			rep.Summary.BySeverity.Medium,
			rep.Summary.BySeverity.Low,
			rep.Summary.BySeverity.Info)
		return
	}

	for _, f := range rep.Findings {
		fmt.Fprintf(b, "%s %s [%s] %s: %s\n",
			st.severity(f.Severity),
			singleLine(f.ID),
			singleLine(string(f.VerificationStatus)),
			singleLine(compactResourceLabel(f.Resource)),
			singleLine(f.Title))
	}
}

func writeFullText(b *strings.Builder, rep *model.Report, st styler) {
	toolName := rep.Tool.Name
	if toolName == "" {
		toolName = "TerraTrack"
	}
	header := toolName
	if rep.Tool.Version != "" {
		header += " " + rep.Tool.Version
	}
	fmt.Fprintf(b, "%s (schema %s)\n", st.bold(header), rep.SchemaVersion)
	if rep.Timestamp != "" {
		fmt.Fprintf(b, "Timestamp: %s\n", rep.Timestamp)
	}
	fmt.Fprintf(b, "Mode: %s\n", valueOrDash(rep.Mode))

	b.WriteString("Inputs:\n")
	if rep.Inputs.Plan != "" {
		fmt.Fprintf(b, "  plan: %s\n", rep.Inputs.Plan)
	}
	if rep.Inputs.State != "" {
		if rep.Inputs.StateSource != "" {
			fmt.Fprintf(b, "  state: %s (source: %s)\n", rep.Inputs.State, rep.Inputs.StateSource)
		} else {
			fmt.Fprintf(b, "  state: %s\n", rep.Inputs.State)
		}
	} else if rep.Inputs.StateSource != "" {
		fmt.Fprintf(b, "  state_source: %s\n", rep.Inputs.StateSource)
	}
	if rep.Inputs.Config != "" {
		fmt.Fprintf(b, "  config: %s\n", rep.Inputs.Config)
	}
	if rep.Inputs.LiveAWS.Enabled {
		fmt.Fprintf(b, "  live_aws: enabled")
		if rep.Inputs.LiveAWS.Region != "" {
			fmt.Fprintf(b, " region=%s", rep.Inputs.LiveAWS.Region)
		}
		if rep.Inputs.LiveAWS.AccountID != "" {
			fmt.Fprintf(b, " account_id=%s", rep.Inputs.LiveAWS.AccountID)
		}
		b.WriteByte('\n')
	} else {
		b.WriteString("  live_aws: disabled\n")
	}
	if rep.Inputs.RuntimeEvidence.Enabled {
		b.WriteString("  runtime_evidence: enabled")
		if rep.Inputs.RuntimeEvidence.Source != "" {
			fmt.Fprintf(b, " source=%s", rep.Inputs.RuntimeEvidence.Source)
		}
		if rep.Inputs.RuntimeEvidence.WindowHours > 0 {
			fmt.Fprintf(b, " window_hours=%d", rep.Inputs.RuntimeEvidence.WindowHours)
		}
		b.WriteByte('\n')
	} else {
		b.WriteString("  runtime_evidence: disabled\n")
	}

	b.WriteString("\nSummary:\n")
	fmt.Fprintf(b, "  findings_total: %d\n", rep.Summary.FindingsTotal)
	if rep.Summary.SuppressedTotal > 0 {
		fmt.Fprintf(b, "  suppressed_total: %d\n", rep.Summary.SuppressedTotal)
	}
	fmt.Fprintf(b, "  by_severity: critical=%d high=%d medium=%d low=%d info=%d\n",
		rep.Summary.BySeverity.Critical,
		rep.Summary.BySeverity.High,
		rep.Summary.BySeverity.Medium,
		rep.Summary.BySeverity.Low,
		rep.Summary.BySeverity.Info)
	fmt.Fprintf(b, "  by_verification: confirmed=%d inferred=%d not_verified=%d\n",
		rep.Summary.ByVerification.Confirmed,
		rep.Summary.ByVerification.Inferred,
		rep.Summary.ByVerification.NotVerified)
	fmt.Fprintf(b, "  checks: completed=%d skipped=%d failed=%d not-applicable=%d\n",
		rep.Summary.Checks.Completed,
		rep.Summary.Checks.Skipped,
		rep.Summary.Checks.Failed,
		rep.Summary.Checks.NotApplicable)

	b.WriteString("\nChecks:\n")
	if len(rep.Checks) == 0 {
		b.WriteString("  (none)\n")
	} else {
		for _, c := range rep.Checks {
			statusLabel := st.checkStatus(c.Status)
			if c.Message != "" {
				fmt.Fprintf(b, "  [%s] %s: %s\n", statusLabel, c.ID, singleLine(c.Message))
			} else {
				fmt.Fprintf(b, "  [%s] %s\n", statusLabel, c.ID)
			}
		}
	}

	b.WriteString("\nFindings:\n")
	if len(rep.Findings) == 0 {
		b.WriteString("  (none)\n")
	} else {
		for i, f := range rep.Findings {
			if i > 0 {
				b.WriteByte('\n')
			}
			fmt.Fprintf(b, "  [%s] %s [%s] %s\n",
				st.severity(f.Severity),
				f.ID,
				string(f.VerificationStatus),
				f.Title)
			fmt.Fprintf(b, "    resource: %s\n", fullResourceLabel(f.Resource))
			if len(f.Supersedes) > 0 {
				fmt.Fprintf(b, "    supersedes: %s\n", strings.Join(f.Supersedes, ", "))
			}
			if len(f.RelatedFindings) > 0 {
				fmt.Fprintf(b, "    related_findings: %s\n", strings.Join(f.RelatedFindings, ", "))
			}
			if hasEvidence(f.Evidence) {
				b.WriteString("    evidence:\n")
				if f.Evidence.Declared != "" {
					writeIndentedField(b, "      ", "declared", f.Evidence.Declared)
				}
				if f.Evidence.State != "" {
					writeIndentedField(b, "      ", "state", f.Evidence.State)
				}
				if f.Evidence.Live != "" {
					writeIndentedField(b, "      ", "live", f.Evidence.Live)
				}
				if f.Evidence.Runtime != "" {
					writeIndentedField(b, "      ", "runtime", f.Evidence.Runtime)
				}
			}
			if f.Remediation != "" {
				writeIndentedField(b, "    ", "remediation", f.Remediation)
			}
		}
	}

	if rep.Summary.SuppressedTotal > 0 {
		b.WriteString("\nSuppressed Findings:\n")
		if len(rep.SuppressedFindings) == 0 {
			b.WriteString("  (none)\n")
		} else {
			for _, sf := range rep.SuppressedFindings {
				id := sf.Finding.ID
				if id == "" {
					id = sf.RuleID
				}
				fmt.Fprintf(b, "  [%s] %s %s (expires %s): %s\n",
					st.wrap("33", "SUPPRESSED"),
					singleLine(id),
					singleLine(compactResourceLabel(sf.Finding.Resource)),
					singleLine(valueOrDash(sf.Expires)),
					singleLine(sf.Reason))
			}
		}
	}

	if len(rep.Warnings) > 0 {
		b.WriteString("\nWarnings:\n")
		for _, warn := range rep.Warnings {
			fmt.Fprintf(b, "  [%s] %s\n", st.wrap("33", "WARN"), singleLine(warn))
		}
	}
}

func hasEvidence(ev model.EvidenceBundle) bool {
	return ev.Declared != "" || ev.State != "" || ev.Live != "" || ev.Runtime != ""
}

func writeIndentedField(b *strings.Builder, indent, label, val string) {
	normalized := strings.ReplaceAll(strings.ReplaceAll(val, "\r\n", "\n"), "\r", "\n")
	lines := strings.Split(normalized, "\n")
	fmt.Fprintf(b, "%s%s: %s\n", indent, label, lines[0])
	for _, line := range lines[1:] {
		fmt.Fprintf(b, "%s  %s\n", indent, line)
	}
}

func compactResourceLabel(ref model.ResourceRef) string {
	switch {
	case ref.TerraformAddress != "":
		return ref.TerraformAddress
	case ref.CloudID != "":
		return ref.CloudID
	case ref.Type != "":
		return ref.Type
	default:
		return "-"
	}
}

func fullResourceLabel(ref model.ResourceRef) string {
	var parts []string
	switch {
	case ref.TerraformAddress != "" && ref.CloudID != "":
		parts = append(parts, fmt.Sprintf("%s (%s)", ref.TerraformAddress, ref.CloudID))
	case ref.TerraformAddress != "":
		parts = append(parts, ref.TerraformAddress)
	case ref.CloudID != "":
		parts = append(parts, ref.CloudID)
	}
	if ref.Type != "" {
		parts = append(parts, fmt.Sprintf("[%s]", ref.Type))
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, " ")
}

func valueOrDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func singleLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

type styler struct {
	enabled bool
}

func newStyler(w io.Writer, noColor bool) styler {
	if noColor || os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return styler{enabled: false}
	}
	f, ok := w.(*os.File)
	if !ok {
		return styler{enabled: false}
	}
	fi, err := f.Stat()
	if err != nil {
		return styler{enabled: false}
	}
	return styler{enabled: (fi.Mode() & os.ModeCharDevice) != 0}
}

func (s styler) wrap(code, text string) string {
	if !s.enabled || text == "" {
		return text
	}
	return "\x1b[" + code + "m" + text + "\x1b[0m"
}

func (s styler) bold(text string) string {
	return s.wrap("1", text)
}

func (s styler) severity(sev model.Severity) string {
	label := strings.ToUpper(string(sev))
	if label == "" {
		label = "UNKNOWN"
	}
	switch sev {
	case model.SeverityCritical:
		return s.wrap("1;31", label)
	case model.SeverityHigh:
		return s.wrap("31", label)
	case model.SeverityMedium:
		return s.wrap("33", label)
	case model.SeverityLow:
		return s.wrap("36", label)
	case model.SeverityInfo:
		return s.wrap("34", label)
	default:
		return label
	}
}

func (s styler) checkStatus(st model.CheckStatus) string {
	label := string(st)
	if label == "" {
		label = "unknown"
	}
	switch st {
	case model.CheckCompleted:
		return s.wrap("32", label)
	case model.CheckSkipped, model.CheckNotApplicable:
		return s.wrap("33", label)
	case model.CheckFailed:
		return s.wrap("31", label)
	default:
		return label
	}
}

func (s styler) probeStatus(st string) string {
	label := st
	if label == "" {
		label = "unknown"
	}
	switch st {
	case "ok":
		return s.wrap("32", label)
	case "access_denied":
		return s.wrap("31", label)
	case "error":
		return s.wrap("1;31", label)
	default:
		return label
	}
}
