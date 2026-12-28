package report

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"path"
	"strings"

	"github.com/alexno10/TerraTrack/internal/model"
)

const (
	sarifSchemaURI = "https://json.schemastore.org/sarif-2.1.0.json"
	sarifVersion   = "2.1.0"
	sarifToolName  = "TerraTrack"
	sarifInfoURI   = "https://github.com/alexno10/TerraTrack"
	sarifHelpBase  = "https://github.com/alexno10/TerraTrack/blob/main/docs/rules.md#"
)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool        sarifTool         `json:"tool"`
	Invocations []sarifInvocation `json:"invocations"`
	Results     []sarifResult     `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string                `json:"name"`
	Version        string                `json:"version,omitempty"`
	InformationURI string                `json:"informationUri"`
	Rules          []sarifRuleDescriptor `json:"rules"`
}

type sarifRuleDescriptor struct {
	ID                   string              `json:"id"`
	Name                 string              `json:"name"`
	ShortDescription     sarifMessage        `json:"shortDescription"`
	FullDescription      sarifMessage        `json:"fullDescription"`
	HelpURI              string              `json:"helpUri"`
	DefaultConfiguration sarifDefaultConfig  `json:"defaultConfiguration"`
	Properties           sarifRuleProperties `json:"properties"`
}

type sarifDefaultConfig struct {
	Level string `json:"level"`
}

type sarifRuleProperties struct {
	Tags             []string `json:"tags"`
	SecuritySeverity string   `json:"security-severity"`
}

type sarifInvocation struct {
	ExecutionSuccessful        bool                `json:"executionSuccessful"`
	EndTimeUTC                 string              `json:"endTimeUtc,omitempty"`
	ToolExecutionNotifications []sarifNotification `json:"toolExecutionNotifications,omitempty"`
}

type sarifNotification struct {
	Level          string                  `json:"level"`
	Message        sarifMessage            `json:"message"`
	AssociatedRule *sarifRuleDescriptorRef `json:"associatedRule,omitempty"`
}

type sarifRuleDescriptorRef struct {
	ID    string `json:"id"`
	Index *int   `json:"index,omitempty"`
}

type sarifResult struct {
	RuleID              string                `json:"ruleId"`
	RuleIndex           *int                  `json:"ruleIndex,omitempty"`
	Level               string                `json:"level"`
	Message             sarifMessage          `json:"message"`
	Locations           []sarifLocation       `json:"locations"`
	PartialFingerprints map[string]string     `json:"partialFingerprints"`
	Suppressions        []sarifSuppression    `json:"suppressions,omitempty"`
	Properties          sarifResultProperties `json:"properties"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation  `json:"physicalLocation"`
	LogicalLocations []sarifLogicalLocation `json:"logicalLocations"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           sarifRegion           `json:"region"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

type sarifLogicalLocation struct {
	Name               string `json:"name"`
	FullyQualifiedName string `json:"fullyQualifiedName"`
	Kind               string `json:"kind,omitempty"`
}

type sarifSuppression struct {
	Kind          string `json:"kind"`
	Status        string `json:"status"`
	Justification string `json:"justification,omitempty"`
}

type sarifResultProperties struct {
	Severity           model.Severity           `json:"severity"`
	VerificationStatus model.VerificationStatus `json:"verification_status"`
	SecuritySeverity   string                   `json:"security-severity"`
	Supersedes         []string                 `json:"supersedes"`
	RelatedFindings    []string                 `json:"related_findings"`
	Evidence           model.EvidenceBundle     `json:"evidence"`
}

type ruleCatalogEntry struct {
	ID              string
	Name            string
	ShortDesc       string
	FullDesc        string
	DefaultSeverity model.Severity
	Tags            []string
}

var sarifRuleCatalog = []ruleCatalogEntry{
	{
		ID:              "TT-DRIFT-001",
		Name:            "UnappliedSecurityFix",
		ShortDesc:       "Unapplied security fix",
		FullDesc:        "Declared Terraform intent removes or restricts a sensitive permissive security group rule, disables public access on EC2 or RDS, or deletes an exposed workload, while recorded state or live AWS still runs the riskier configuration.",
		DefaultSeverity: model.SeverityHigh,
		Tags:            []string{"security", "aws", "terraform", "drift"},
	},
	{
		ID:              "TT-DRIFT-002",
		Name:            "ShadowClickOpsIngressRule",
		ShortDesc:       "Shadow ClickOps ingress rule",
		FullDesc:        "A Terraform-managed live AWS security group contains a permissive ingress rule covering a broad CIDR or sensitive port that exists in neither the Terraform plan nor state.",
		DefaultSeverity: model.SeverityHigh,
		Tags:            []string{"security", "aws", "terraform", "drift", "network"},
	},
	{
		ID:              "TT-DRIFT-003",
		Name:            "UnmanagedPublicExposureDrift",
		ShortDesc:       "Unmanaged public exposure drift",
		FullDesc:        "A workload declared private in Terraform is effectively publicly reachable in live AWS due to an out-of-band public IP, EIP, publicly_accessible setting, or Internet Gateway route.",
		DefaultSeverity: model.SeverityHigh,
		Tags:            []string{"security", "aws", "terraform", "drift", "network"},
	},
	{
		ID:              "TT-NET-001",
		Name:            "EffectivePublicExposureOnSensitivePort",
		ShortDesc:       "Effective public exposure on sensitive port",
		FullDesc:        "A workload resides in a public subnet with public addressing and an attached security group permitting 0.0.0.0/0 or ::/0 on a sensitive port or wildcard range.",
		DefaultSeverity: model.SeverityCritical,
		Tags:            []string{"security", "aws", "terraform", "network", "exposure"},
	},
	{
		ID:              "TT-NET-002",
		Name:            "TopologyMitigatedPermissiveIngressRule",
		ShortDesc:       "Topology-mitigated permissive ingress rule",
		FullDesc:        "An attached security group permits 0.0.0.0/0 or ::/0 on a sensitive port, but attached workloads currently lack effective public reachability. Restricting the rule improves defense in depth.",
		DefaultSeverity: model.SeverityLow,
		Tags:            []string{"security", "aws", "terraform", "network", "defense-in-depth"},
	},
	{
		ID:              "TT-NET-003",
		Name:            "ConfirmedActiveExternalTrafficOnExposedSensitivePort",
		ShortDesc:       "Confirmed active external traffic on exposed sensitive port",
		FullDesc:        "An effectively publicly exposed sensitive port has observed ACCEPT ingress traffic from public external source IPs within the runtime Flow Logs window.",
		DefaultSeverity: model.SeverityCritical,
		Tags:            []string{"security", "aws", "terraform", "network", "runtime"},
	},
	{
		ID:              "TT-NET-004",
		Name:            "UnusedBroadCIDRIngressRule",
		ShortDesc:       "Unused broad-CIDR ingress rule",
		FullDesc:        "An attached security group rule allowing a broad CIDR recorded zero qualifying ACCEPT ingress flows across the evaluated runtime Flow Logs window.",
		DefaultSeverity: model.SeverityMedium,
		Tags:            []string{"security", "aws", "terraform", "network", "runtime"},
	},
	{
		ID:              "TT-OBS-001",
		Name:            "MissingRuntimeVisibility",
		ShortDesc:       "Missing runtime visibility (VPC Flow Logs disabled)",
		FullDesc:        "A VPC or subnet hosting in-scope workloads lacks an active VPC Flow Log capturing ALL or ACCEPT traffic, preventing runtime traffic verification.",
		DefaultSeverity: model.SeverityMedium,
		Tags:            []string{"security", "aws", "terraform", "observability", "flow-logs"},
	},
}

// WriteSARIF writes rep as deterministic SARIF 2.1.0 JSON with a trailing newline
// without mutating rep or any of its nested slices.
func WriteSARIF(w io.Writer, rep *model.Report, noTimestamp bool) error {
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

	ruleDescriptors, ruleIndexByID := buildSARIFRuleDescriptors()

	results := make([]sarifResult, 0, len(out.Findings)+len(out.SuppressedFindings))
	for _, f := range out.Findings {
		results = append(results, buildSARIFResult(f, nil, out.Inputs, ruleIndexByID))
	}
	for _, sf := range out.SuppressedFindings {
		f := sf.Finding
		if f.ID == "" {
			f.ID = sf.RuleID
		}
		justification := strings.TrimSpace(sf.Reason)
		if exp := strings.TrimSpace(sf.Expires); exp != "" {
			if justification != "" {
				justification = fmt.Sprintf("%s (expires %s)", justification, exp)
			} else {
				justification = fmt.Sprintf("expires %s", exp)
			}
		}
		supp := []sarifSuppression{
			{
				Kind:          "inSource",
				Status:        "accepted",
				Justification: justification,
			},
		}
		results = append(results, buildSARIFResult(f, supp, out.Inputs, ruleIndexByID))
	}

	notifications := make([]sarifNotification, 0)
	failedCheckCount := 0
	for _, c := range out.Checks {
		if c.Status != model.CheckFailed {
			continue
		}
		failedCheckCount++
		msg := fmt.Sprintf("check %s failed", c.ID)
		if detail := strings.TrimSpace(c.Message); detail != "" {
			msg = fmt.Sprintf("%s: %s", msg, detail)
		}
		var assocRule *sarifRuleDescriptorRef
		if c.ID != "" {
			assocRule = &sarifRuleDescriptorRef{ID: c.ID}
			if idx, ok := ruleIndexByID[c.ID]; ok {
				idxCopy := idx
				assocRule.Index = &idxCopy
			}
		}
		notifications = append(notifications, sarifNotification{
			Level:          "error",
			Message:        sarifMessage{Text: msg},
			AssociatedRule: assocRule,
		})
	}
	for _, warn := range out.Warnings {
		notifications = append(notifications, sarifNotification{
			Level:   "warning",
			Message: sarifMessage{Text: warn},
		})
	}

	inv := sarifInvocation{
		ExecutionSuccessful:        out.Summary.Checks.Failed == 0 && failedCheckCount == 0,
		ToolExecutionNotifications: notifications,
	}
	if !noTimestamp && out.Timestamp != "" {
		inv.EndTimeUTC = out.Timestamp
	}

	doc := sarifLog{
		Schema:  sarifSchemaURI,
		Version: sarifVersion,
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:           sarifToolName,
						Version:        out.Tool.Version,
						InformationURI: sarifInfoURI,
						Rules:          ruleDescriptors,
					},
				},
				Invocations: []sarifInvocation{inv},
				Results:     results,
			},
		},
	}

	return encodeIndentedJSON(w, &doc)
}

func buildSARIFRuleDescriptors() ([]sarifRuleDescriptor, map[string]int) {
	descriptors := make([]sarifRuleDescriptor, len(sarifRuleCatalog))
	indexByID := make(map[string]int, len(sarifRuleCatalog))
	for i, entry := range sarifRuleCatalog {
		indexByID[entry.ID] = i
		tags := make([]string, len(entry.Tags))
		copy(tags, entry.Tags)
		descriptors[i] = sarifRuleDescriptor{
			ID:               entry.ID,
			Name:             entry.Name,
			ShortDescription: sarifMessage{Text: entry.ShortDesc},
			FullDescription:  sarifMessage{Text: entry.FullDesc},
			HelpURI:          sarifHelpBase + strings.ToLower(entry.ID),
			DefaultConfiguration: sarifDefaultConfig{
				Level: sarifLevelForSeverity(entry.DefaultSeverity),
			},
			Properties: sarifRuleProperties{
				Tags:             tags,
				SecuritySeverity: sarifSecuritySeverity(entry.DefaultSeverity),
			},
		}
	}
	return descriptors, indexByID
}

func buildSARIFResult(f model.Finding, suppressions []sarifSuppression, inputs model.InputsMeta, ruleIndexByID map[string]int) sarifResult {
	resKey := sarifResourceKey(f.Resource)
	var ruleIdx *int
	if idx, ok := ruleIndexByID[f.ID]; ok {
		idxCopy := idx
		ruleIdx = &idxCopy
	}

	supersedes := f.Supersedes
	if supersedes == nil {
		supersedes = []string{}
	}
	related := f.RelatedFindings
	if related == nil {
		related = []string{}
	}

	return sarifResult{
		RuleID:    f.ID,
		RuleIndex: ruleIdx,
		Level:     sarifLevelForSeverity(f.Severity),
		Message:   sarifMessage{Text: formatSARIFMessage(f)},
		Locations: []sarifLocation{
			{
				PhysicalLocation: sarifPhysicalLocation{
					ArtifactLocation: sarifArtifactLocation{
						URI: sarifArtifactURI(inputs, resKey),
					},
					Region: sarifRegion{
						StartLine: 1,
					},
				},
				LogicalLocations: []sarifLogicalLocation{
					buildSARIFLogicalLocation(f.Resource),
				},
			},
		},
		PartialFingerprints: map[string]string{
			"primaryLocationLineHash": sarifFingerprint(f.ID, resKey, f.Title),
		},
		Suppressions: suppressions,
		Properties: sarifResultProperties{
			Severity:           f.Severity,
			VerificationStatus: f.VerificationStatus,
			SecuritySeverity:   sarifSecuritySeverity(f.Severity),
			Supersedes:         supersedes,
			RelatedFindings:    related,
			Evidence:           f.Evidence,
		},
	}
}

func sarifLevelForSeverity(sev model.Severity) string {
	switch sev {
	case model.SeverityCritical, model.SeverityHigh:
		return "error"
	case model.SeverityMedium:
		return "warning"
	case model.SeverityLow, model.SeverityInfo:
		return "note"
	default:
		return "note"
	}
}

func sarifSecuritySeverity(sev model.Severity) string {
	switch sev {
	case model.SeverityCritical:
		return "9.5"
	case model.SeverityHigh:
		return "7.8"
	case model.SeverityMedium:
		return "5.5"
	case model.SeverityLow:
		return "3.0"
	case model.SeverityInfo:
		return "1.0"
	default:
		return "1.0"
	}
}

func sarifResourceKey(ref model.ResourceRef) string {
	if addr := strings.TrimSpace(ref.TerraformAddress); addr != "" {
		return addr
	}
	if cid := strings.TrimSpace(ref.CloudID); cid != "" {
		return cid
	}
	if typ := strings.TrimSpace(ref.Type); typ != "" {
		return typ
	}
	return "unknown"
}

func sarifArtifactURI(inputs model.InputsMeta, resourceKey string) string {
	raw := strings.TrimSpace(inputs.Plan)
	if raw == "" {
		raw = strings.TrimSpace(inputs.State)
	}
	if raw != "" {
		return normalizeSARIFURI(raw)
	}
	key := strings.TrimSpace(resourceKey)
	if key == "" {
		key = "unknown"
	}
	return "terraform/" + normalizeSARIFURI(key)
}

func normalizeSARIFURI(raw string) string {
	s := strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")
	cleaned := path.Clean(s)
	if cleaned == "." {
		return s
	}
	return cleaned
}

func buildSARIFLogicalLocation(ref model.ResourceRef) sarifLogicalLocation {
	fqn := strings.TrimSpace(ref.TerraformAddress)
	if fqn == "" {
		fqn = strings.TrimSpace(ref.CloudID)
	}
	name := fqn
	if name == "" {
		name = strings.TrimSpace(ref.Type)
	}
	if name == "" {
		name = "unknown"
	}
	if fqn == "" {
		fqn = name
	}
	return sarifLogicalLocation{
		Name:               name,
		FullyQualifiedName: fqn,
		Kind:               strings.TrimSpace(ref.Type),
	}
}

func sarifFingerprint(ruleID, resourceKey, title string) string {
	sum := sha256.Sum256([]byte(ruleID + "|" + resourceKey + "|" + title))
	return hex.EncodeToString(sum[:])
}

func formatSARIFMessage(f model.Finding) string {
	var lines []string
	title := strings.TrimSpace(f.Title)
	if title == "" {
		title = f.ID
	}
	if f.VerificationStatus != "" {
		lines = append(lines, fmt.Sprintf("%s (verification: %s)", title, f.VerificationStatus))
	} else {
		lines = append(lines, title)
	}

	var evParts []string
	if s := strings.TrimSpace(f.Evidence.Declared); s != "" {
		evParts = append(evParts, "declared: "+s)
	}
	if s := strings.TrimSpace(f.Evidence.State); s != "" {
		evParts = append(evParts, "state: "+s)
	}
	if s := strings.TrimSpace(f.Evidence.Live); s != "" {
		evParts = append(evParts, "live: "+s)
	}
	if s := strings.TrimSpace(f.Evidence.Runtime); s != "" {
		evParts = append(evParts, "runtime: "+s)
	}
	if len(evParts) > 0 {
		lines = append(lines, "Evidence: "+strings.Join(evParts, "; "))
	}

	if rem := strings.TrimSpace(f.Remediation); rem != "" {
		lines = append(lines, "Remediation: "+rem)
	}
	return strings.Join(lines, "\n")
}
