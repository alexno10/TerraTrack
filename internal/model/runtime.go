package model

import "time"

type TimeWindow struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
}

type FlowLogCoverage struct {
	ResourceID       string     `json:"resource_id"`
	ResourceType     string     `json:"resource_type"`
	Active           bool       `json:"active"`
	TrafficType      string     `json:"traffic_type"`
	CreatedAt        *time.Time `json:"created_at,omitempty"`
	HasFlowDirection bool       `json:"has_flow_direction"`
	HasTCPFlags      bool       `json:"has_tcp_flags"`
}

type FlowObservation struct {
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

type RuntimeEvidence struct {
	SchemaVersion   string            `json:"schema_version"`
	Source          string            `json:"source"`
	AccountID       string            `json:"account_id"`
	Region          string            `json:"region"`
	Window          TimeWindow        `json:"window"`
	FlowLogCoverage []FlowLogCoverage `json:"flow_log_coverage"`
	Observations    []FlowObservation `json:"observations"`
}

type ProbeResult struct {
	Action  string `json:"action"`
	Status  string `json:"status"`
	Message string `json:"message"`
}

type DoctorResult struct {
	AccountID       string        `json:"account_id"`
	ARN             string        `json:"arn"`
	Region          string        `json:"region"`
	Probes          []ProbeResult `json:"probes"`
	AllOK           bool          `json:"all_ok"`
	HasAccessDenied bool          `json:"has_access_denied"`
}
