package runtime

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/alexno10/TerraTrack/internal/model"
)

// ValidationError signals malformed or schema-invalid runtime evidence.
type ValidationError struct {
	Msg string
}

func (e *ValidationError) Error() string {
	return "runtime evidence validation error: " + e.Msg
}

// IOError signals a failure opening or reading a runtime evidence source.
type IOError struct {
	Path string
	Err  error
}

func (e *IOError) Error() string {
	if e.Path != "" {
		return fmt.Sprintf("runtime evidence IO error (%s): %v", e.Path, e.Err)
	}
	return fmt.Sprintf("runtime evidence IO error: %v", e.Err)
}

func (e *IOError) Unwrap() error {
	return e.Err
}

type rawRuntimeEvidence struct {
	SchemaVersion   string               `json:"schema_version"`
	Source          string               `json:"source"`
	AccountID       string               `json:"account_id"`
	Region          string               `json:"region"`
	Window          rawTimeWindow        `json:"window"`
	FlowLogCoverage []rawFlowLogCoverage `json:"flow_log_coverage"`
	Observations    []rawFlowObservation `json:"observations"`
}

type rawTimeWindow struct {
	Start string `json:"start"`
	End   string `json:"end"`
}

type rawFlowLogCoverage struct {
	ResourceID       string  `json:"resource_id"`
	ResourceType     string  `json:"resource_type"`
	Active           bool    `json:"active"`
	TrafficType      string  `json:"traffic_type"`
	CreatedAt        *string `json:"created_at,omitempty"`
	HasFlowDirection bool    `json:"has_flow_direction"`
	HasTCPFlags      bool    `json:"has_tcp_flags"`
}

type rawFlowObservation struct {
	InterfaceID      string   `json:"interface_id"`
	WorkloadHint     string   `json:"workload_hint,omitempty"`
	DstAddr          string   `json:"dst_addr"`
	DstPort          int      `json:"dst_port"`
	Protocol         string   `json:"protocol"`
	Direction        string   `json:"direction"`
	TCPSynOnly       *bool    `json:"tcp_syn_only,omitempty"`
	SrcIsPublic      bool     `json:"src_is_public"`
	ObservedSrcCIDRs []string `json:"observed_src_cidrs"`
	Action           string   `json:"action"`
	PacketCount      int64    `json:"packet_count"`
	ByteCount        int64    `json:"byte_count"`
}

func LoadFile(path string) (*model.RuntimeEvidence, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, &IOError{Path: path, Err: err}
	}
	return Load(bytes.NewReader(data))
}

// Load parses and validates a v1 runtime evidence JSON document from r.
func Load(r io.Reader) (*model.RuntimeEvidence, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, &IOError{Err: err}
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, &ValidationError{Msg: "empty JSON input"}
	}

	var raw *rawRuntimeEvidence
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&raw); err != nil {
		return nil, &ValidationError{Msg: fmt.Sprintf("invalid JSON syntax: %v", err)}
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, &ValidationError{Msg: "unexpected trailing data after JSON object"}
	}
	if raw == nil {
		return nil, &ValidationError{Msg: "root JSON value must be an object"}
	}

	if raw.SchemaVersion != "v1" {
		return nil, &ValidationError{Msg: fmt.Sprintf("unsupported schema_version %q (expected \"v1\")", raw.SchemaVersion)}
	}

	start, err := parseRFC3339("window.start", raw.Window.Start)
	if err != nil {
		return nil, err
	}
	end, err := parseRFC3339("window.end", raw.Window.End)
	if err != nil {
		return nil, err
	}
	if !end.After(start) {
		return nil, &ValidationError{Msg: fmt.Sprintf("window.end (%s) must be after window.start (%s)", raw.Window.End, raw.Window.Start)}
	}

	coverages := make([]model.FlowLogCoverage, len(raw.FlowLogCoverage))
	for i, c := range raw.FlowLogCoverage {
		switch c.ResourceType {
		case "vpc", "subnet", "eni":
		default:
			return nil, &ValidationError{Msg: fmt.Sprintf("flow_log_coverage[%d].resource_type %q must be one of vpc, subnet, eni", i, c.ResourceType)}
		}
		switch c.TrafficType {
		case "ALL", "ACCEPT", "REJECT":
		default:
			return nil, &ValidationError{Msg: fmt.Sprintf("flow_log_coverage[%d].traffic_type %q must be one of ALL, ACCEPT, REJECT", i, c.TrafficType)}
		}

		var createdAt *time.Time
		if c.CreatedAt != nil {
			t, err := parseRFC3339(fmt.Sprintf("flow_log_coverage[%d].created_at", i), *c.CreatedAt)
			if err != nil {
				return nil, err
			}
			createdAt = &t
		}

		coverages[i] = model.FlowLogCoverage{
			ResourceID:       c.ResourceID,
			ResourceType:     c.ResourceType,
			Active:           c.Active,
			TrafficType:      c.TrafficType,
			CreatedAt:        createdAt,
			HasFlowDirection: c.HasFlowDirection,
			HasTCPFlags:      c.HasTCPFlags,
		}
	}

	observations := make([]model.FlowObservation, len(raw.Observations))
	for i, o := range raw.Observations {
		dir := o.Direction
		if dir == "" {
			dir = "unknown"
		}
		switch dir {
		case "ingress", "egress", "unknown":
		default:
			return nil, &ValidationError{Msg: fmt.Sprintf("observations[%d].direction %q must be one of ingress, egress, unknown", i, o.Direction)}
		}
		switch o.Action {
		case "ACCEPT", "REJECT":
		default:
			return nil, &ValidationError{Msg: fmt.Sprintf("observations[%d].action %q must be ACCEPT or REJECT", i, o.Action)}
		}
		if o.DstPort < 0 || o.DstPort > 65535 {
			return nil, &ValidationError{Msg: fmt.Sprintf("observations[%d].dst_port %d out of range 0..65535", i, o.DstPort)}
		}
		if o.PacketCount < 0 {
			return nil, &ValidationError{Msg: fmt.Sprintf("observations[%d].packet_count %d must be >= 0", i, o.PacketCount)}
		}
		if o.ByteCount < 0 {
			return nil, &ValidationError{Msg: fmt.Sprintf("observations[%d].byte_count %d must be >= 0", i, o.ByteCount)}
		}

		var cidrs []string
		if o.ObservedSrcCIDRs != nil {
			cidrs = make([]string, len(o.ObservedSrcCIDRs))
			for j, rawCIDR := range o.ObservedSrcCIDRs {
				norm, err := model.NormalizeCIDR(rawCIDR)
				if err != nil {
					return nil, &ValidationError{Msg: fmt.Sprintf("observations[%d].observed_src_cidrs[%d]: %v", i, j, err)}
				}
				cidrs[j] = norm
			}
		}

		observations[i] = model.FlowObservation{
			InterfaceID:      o.InterfaceID,
			WorkloadHint:     o.WorkloadHint,
			DstAddr:          o.DstAddr,
			DstPort:          o.DstPort,
			Protocol:         model.NormalizeProtocol(o.Protocol),
			Direction:        dir,
			TCPSynOnly:       o.TCPSynOnly,
			SrcIsPublic:      o.SrcIsPublic,
			ObservedSrcCIDRs: cidrs,
			Action:           o.Action,
			PacketCount:      o.PacketCount,
			ByteCount:        o.ByteCount,
		}
	}

	return &model.RuntimeEvidence{
		SchemaVersion:   raw.SchemaVersion,
		Source:          raw.Source,
		AccountID:       raw.AccountID,
		Region:          raw.Region,
		Window:          model.TimeWindow{Start: start, End: end},
		FlowLogCoverage: coverages,
		Observations:    observations,
	}, nil
}

func parseRFC3339(field, value string) (time.Time, error) {
	if value == "" {
		return time.Time{}, &ValidationError{Msg: fmt.Sprintf("%s must be a valid RFC3339 timestamp", field)}
	}
	t, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return time.Time{}, &ValidationError{Msg: fmt.Sprintf("%s %q is not a valid RFC3339 timestamp: %v", field, value, err)}
	}
	return t, nil
}
