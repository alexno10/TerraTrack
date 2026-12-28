package report

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"

	"github.com/alexno10/TerraTrack/internal/model"
)

const defaultSchemaVersion = "v1"

// WriteJSON writes rep as deterministic indented JSON v1 with a trailing newline
// without mutating rep or any of its nested slices.
func WriteJSON(w io.Writer, rep *model.Report, noTimestamp bool) error {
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
	if noTimestamp {
		out.Timestamp = ""
	}
	out.SortDeterministic()

	return encodeIndentedJSON(w, &out)
}

// WriteDoctorJSON writes res as indented JSON with a trailing newline without mutating res.
func WriteDoctorJSON(w io.Writer, res *model.DoctorResult) error {
	if w == nil {
		return fmt.Errorf("report writer is nil")
	}
	if res == nil {
		return fmt.Errorf("doctor result is nil")
	}

	out := cloneDoctorResult(res)
	return encodeIndentedJSON(w, &out)
}

func encodeIndentedJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func cloneReport(rep *model.Report) model.Report {
	out := *rep
	if rep.Checks != nil {
		out.Checks = slices.Clone(rep.Checks)
	}
	if rep.Findings != nil {
		out.Findings = make([]model.Finding, len(rep.Findings))
		for i, f := range rep.Findings {
			out.Findings[i] = cloneFinding(f)
		}
	}
	if rep.SuppressedFindings != nil {
		out.SuppressedFindings = make([]model.SuppressedFinding, len(rep.SuppressedFindings))
		for i, sf := range rep.SuppressedFindings {
			sf.Finding = cloneFinding(sf.Finding)
			out.SuppressedFindings[i] = sf
		}
	}
	if rep.Warnings != nil {
		out.Warnings = slices.Clone(rep.Warnings)
	}
	return out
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

func cloneDoctorResult(res *model.DoctorResult) model.DoctorResult {
	out := *res
	if res.Probes == nil {
		out.Probes = []model.ProbeResult{}
	} else {
		out.Probes = slices.Clone(res.Probes)
	}
	return out
}
