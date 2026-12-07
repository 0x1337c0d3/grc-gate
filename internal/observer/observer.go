// Package observer implements Phase 4 continuous runtime & repository drift
// observation across three dimensions (Dependency/SBOM drift, Infrastructure/Policy
// drift, and Agent Behavioral drift) paired with the circuit-breaker killswitch.
package observer

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/0x1337c0d3/grc-gate/internal/core"
	"github.com/0x1337c0d3/grc-gate/internal/scanners"
	"gopkg.in/yaml.v3"
)

const (
	BaselineRelPath  = ".grc/evidence/drift-baseline.json"
	TelemetryRelPath = ".grc/evidence/agent-telemetry.json"
)

var trackedDependencyManifests = []string{
	"go.mod",
	"go.sum",
	"Cargo.lock",
	"package-lock.json",
	"pnpm-lock.yaml",
	"yarn.lock",
	"poetry.lock",
	"uv.lock",
	"requirements.txt",
}

type DriftCategory string

const (
	CategoryDependencySBOM       DriftCategory = "dependency_sbom"
	CategoryInfrastructurePolicy DriftCategory = "infrastructure_policy"
	CategoryAgentBehavior        DriftCategory = "agent_behavior"
)

type DriftObservation struct {
	Category      DriftCategory `json:"category"`
	Source        string        `json:"source"`
	DriftDetected bool          `json:"drift_detected"`
	Details       string        `json:"details"`
}

type DriftBaseline struct {
	Version          int               `json:"version"`
	CreatedAt        string            `json:"created_at"`
	CommitSHA        string            `json:"commit_sha"`
	ManifestDigests  map[string]string `json:"manifest_digests"`
	GoDirectModules  []string          `json:"go_direct_modules,omitempty"`
	SBOMPackages     []string          `json:"sbom_packages,omitempty"`
	GovernanceHashes map[string]string `json:"governance_hashes"`
}

type TelemetryEvent struct {
	Timestamp  string `json:"timestamp"`
	Outcome    string `json:"outcome"` // "passed" | "rejected"
	OutOfScope bool   `json:"out_of_scope,omitempty"`
	Reason     string `json:"reason,omitempty"`
}

type AgentTelemetry struct {
	Version               int              `json:"version"`
	ConsecutiveRejections int              `json:"consecutive_rejections"`
	TotalRejections       int              `json:"total_rejections"`
	OutOfScopeAttempts    int              `json:"out_of_scope_attempts"`
	Events                []TelemetryEvent `json:"events"`
}

type ObserveOptions struct {
	SBOMFile      string
	IaCDriftFile  string
	TelemetryFile string
	ScanVulns     bool
	DryRun        bool // Evaluate without mutating .grc/vision.yaml
}

type ObservationReport struct {
	GeneratedAt             string              `json:"generated_at"`
	BaselineFound           bool                `json:"baseline_found"`
	DriftDetected           bool                `json:"drift_detected"`
	PreviousKillswitchState core.KillswitchState `json:"previous_killswitch_state"`
	EffectiveKillswitch     core.KillswitchState `json:"effective_killswitch_state"`
	KillswitchTrippedNow    bool                `json:"killswitch_tripped_now"`
	IncidentArtifact        string              `json:"incident_artifact,omitempty"`
	ConsecutiveRejections   int                 `json:"consecutive_rejections"`
	MaxAllowedRejections    int                 `json:"max_allowed_rejections"`
	Observations            []DriftObservation  `json:"observations"`
}

type ResetReceipt struct {
	ResetAt           string `json:"reset_at"`
	Actor             string `json:"actor"`
	IncidentNote      string `json:"incident_note"`
	BaselineRefreshed bool   `json:"baseline_refreshed"`
	ReceiptPath       string `json:"receipt_path"`
}

// SaveBaseline snapshots current dependency manifests, direct Go modules, optional SBOM packages,
// and `.grc/` governance file digests to `.grc/evidence/drift-baseline.json`.
func SaveBaseline(repoRoot string, sbomPath string) (*DriftBaseline, error) {
	manifests := collectManifestDigests(repoRoot)
	goMods := parseGoModDirectModules(filepath.Join(repoRoot, "go.mod"))
	govHashes, err := collectGovernanceHashes(repoRoot)
	if err != nil {
		return nil, err
	}

	var sbomPkgs []string
	if sbomPath != "" {
		pkgs, err := parseSBOMPackages(resolvePath(repoRoot, sbomPath))
		if err != nil {
			return nil, err
		}
		sbomPkgs = pkgs
	}

	bl := &DriftBaseline{
		Version:          1,
		CreatedAt:        time.Now().UTC().Format(time.RFC3339),
		CommitSHA:        headSHA(repoRoot),
		ManifestDigests:  manifests,
		GoDirectModules:  goMods,
		SBOMPackages:     sbomPkgs,
		GovernanceHashes: govHashes,
	}

	outPath := filepath.Join(repoRoot, BaselineRelPath)
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		return nil, err
	}
	b, err := json.MarshalIndent(bl, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(outPath, append(b, '\n'), 0o644); err != nil {
		return nil, err
	}
	return bl, nil
}

// RecordAgentOutcome updates `.grc/evidence/agent-telemetry.json` with a pass or rejection event.
func RecordAgentOutcome(repoRoot string, passed bool, outOfScope bool, reason string) (*AgentTelemetry, error) {
	telPath := filepath.Join(repoRoot, TelemetryRelPath)
	tel := loadTelemetryOrDefault(telPath)

	outcome := "passed"
	if passed {
		tel.ConsecutiveRejections = 0
	} else {
		outcome = "rejected"
		tel.ConsecutiveRejections++
		tel.TotalRejections++
		if outOfScope {
			tel.OutOfScopeAttempts++
		}
	}

	tel.Events = append(tel.Events, TelemetryEvent{
		Timestamp:  time.Now().UTC().Format(time.RFC3339),
		Outcome:    outcome,
		OutOfScope: outOfScope,
		Reason:     reason,
	})
	if len(tel.Events) > 50 {
		tel.Events = tel.Events[len(tel.Events)-50:]
	}

	if err := os.MkdirAll(filepath.Dir(telPath), 0o755); err != nil {
		return nil, err
	}
	b, err := json.MarshalIndent(tel, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(telPath, append(b, '\n'), 0o644); err != nil {
		return nil, err
	}
	return tel, nil
}

// Evaluate inspects all three drift dimensions and trips `.grc/vision.yaml` if thresholds are breached
// (unless `opts.DryRun` is true or `halt_auto_merge_on_drift` is false).
func Evaluate(repoRoot string, g *core.Graph, opts ObserveOptions) (*ObservationReport, error) {
	var observations []DriftObservation
	baseline, hasBaseline, err := readBaseline(repoRoot)
	if err != nil {
		return nil, err
	}

	// 1. Dependency & SBOM Drift
	currentManifests := collectManifestDigests(repoRoot)
	if hasBaseline {
		depDrifts := diffMapDigests(baseline.ManifestDigests, currentManifests)
		if len(depDrifts) == 0 {
			observations = append(observations, DriftObservation{
				Category:      CategoryDependencySBOM,
				Source:        "dependency-manifests",
				DriftDetected: false,
				Details:       fmt.Sprintf("All %d tracked dependency manifest(s) match baseline (%s).", len(currentManifests), shortCommit(baseline.CommitSHA)),
			})
		} else {
			currentGoMods := parseGoModDirectModules(filepath.Join(repoRoot, "go.mod"))
			addedMods := diffAddedStrings(baseline.GoDirectModules, currentGoMods)
			detail := fmt.Sprintf("Dependency manifest drift relative to baseline: %s", strings.Join(depDrifts, "; "))
			if len(addedMods) > 0 {
				detail += fmt.Sprintf(" (unapproved new module(s): %s)", strings.Join(addedMods, ", "))
			}
			observations = append(observations, DriftObservation{
				Category:      CategoryDependencySBOM,
				Source:        "dependency-manifests",
				DriftDetected: true,
				Details:       detail,
			})
		}
	} else {
		observations = append(observations, DriftObservation{
			Category:      CategoryDependencySBOM,
			Source:        "dependency-manifests",
			DriftDetected: false,
			Details:       fmt.Sprintf("Tracked %d dependency manifest(s) (no drift-baseline.json saved yet; run `grc-gate observe --save-baseline`).", len(currentManifests)),
		})
	}

	if opts.SBOMFile != "" {
		pkgs, err := parseSBOMPackages(resolvePath(repoRoot, opts.SBOMFile))
		if err != nil {
			return nil, err
		}
		if hasBaseline && len(baseline.SBOMPackages) > 0 {
			added := diffAddedStrings(baseline.SBOMPackages, pkgs)
			observations = append(observations, DriftObservation{
				Category:      CategoryDependencySBOM,
				Source:        "sbom:" + opts.SBOMFile,
				DriftDetected: len(added) > 0,
				Details: func() string {
					if len(added) > 0 {
						return fmt.Sprintf("SBOM contains %d unapproved package(s): %s", len(added), strings.Join(added, ", "))
					}
					return fmt.Sprintf("All %d SBOM package(s) match approved baseline.", len(pkgs))
				}(),
			})
		} else {
			observations = append(observations, DriftObservation{
				Category:      CategoryDependencySBOM,
				Source:        "sbom:" + opts.SBOMFile,
				DriftDetected: false,
				Details:       fmt.Sprintf("Parsed %d package(s) from SBOM.", len(pkgs)),
			})
		}
	}

	if opts.ScanVulns {
		for _, binName := range []string{"govulncheck", "trivy"} {
			if scanners.ProbeBinary(binName).Installed {
				spec, _ := scanners.ParseSpec(binName)
				res := scanners.RunScanner(repoRoot, spec)
				observations = append(observations, DriftObservation{
					Category:      CategoryDependencySBOM,
					Source:        "vuln-scan:" + binName,
					DriftDetected: !res.Passed,
					Details:       fmt.Sprintf("%s completed in %dms (%d finding(s))", binName, res.DurationMs, len(res.Findings)),
				})
			}
		}
	}

	// 2. Infrastructure, Policy & Test Lock Drift
	baseRef := core.ResolveBaseRef(repoRoot, "")
	lockRep, err := core.VerifyTestLocks(repoRoot, g, baseRef, "")
	if err != nil {
		return nil, err
	}
	observations = append(observations, DriftObservation{
		Category:      CategoryInfrastructurePolicy,
		Source:        "immutable-test-locks",
		DriftDetected: !lockRep.Passed,
		Details: func() string {
			if lockRep.Passed {
				return fmt.Sprintf("All %d SHA-256 locked compliance test(s) match baseline.", lockRep.VerifiedCount)
			}
			return fmt.Sprintf("Immutable test lock drift detected (%d violation(s)).", len(lockRep.Violations))
		}(),
	})

	if hasBaseline && len(baseline.GovernanceHashes) > 0 {
		currGov, err := collectGovernanceHashes(repoRoot)
		if err != nil {
			return nil, err
		}
		govDrifts := diffMapDigests(baseline.GovernanceHashes, currGov)
		observations = append(observations, DriftObservation{
			Category:      CategoryInfrastructurePolicy,
			Source:        "grc-policy-definitions",
			DriftDetected: len(govDrifts) > 0,
			Details: func() string {
				if len(govDrifts) > 0 {
					return "Governance/policy file drift relative to baseline: " + strings.Join(govDrifts, "; ")
				}
				return fmt.Sprintf("All %d governance/policy YAML file(s) match baseline.", len(currGov))
			}(),
		})
	}

	if opts.IaCDriftFile != "" {
		iacDrifted, iacMsg, err := inspectIaCDriftReport(resolvePath(repoRoot, opts.IaCDriftFile))
		if err != nil {
			return nil, err
		}
		observations = append(observations, DriftObservation{
			Category:      CategoryInfrastructurePolicy,
			Source:        "iac:" + opts.IaCDriftFile,
			DriftDetected: iacDrifted,
			Details:       iacMsg,
		})
	}

	// 3. Agent Behavioral Drift (Consecutive Rejections vs Threshold)
	telPath := filepath.Join(repoRoot, TelemetryRelPath)
	if opts.TelemetryFile != "" {
		telPath = resolvePath(repoRoot, opts.TelemetryFile)
	}
	tel := loadTelemetryOrDefault(telPath)
	maxRej := g.Vision.Killswitch.MaxConsecutiveAgentRejections
	if maxRej <= 0 {
		maxRej = 3
	}
	behavDrift := tel.ConsecutiveRejections >= maxRej
	observations = append(observations, DriftObservation{
		Category:      CategoryAgentBehavior,
		Source:        "agent-telemetry",
		DriftDetected: behavDrift,
		Details: fmt.Sprintf(
			"Consecutive agent rejections: %d / %d threshold (total_rejections=%d, out_of_scope_attempts=%d)",
			tel.ConsecutiveRejections, maxRej, tel.TotalRejections, tel.OutOfScopeAttempts,
		),
	})

	anyDrift := false
	for _, o := range observations {
		if o.DriftDetected {
			anyDrift = true
			break
		}
	}

	prevState := g.Vision.Killswitch.State
	effectiveState := prevState
	trippedNow := false
	incidentPath := ""

	if anyDrift && g.Vision.Killswitch.HaltAutoMergeOnDrift && !opts.DryRun {
		effectiveState = core.KillswitchTripped
		if prevState != core.KillswitchTripped {
			trippedNow = true
		}
		if err := setVisionKillswitchState(repoRoot, core.KillswitchTripped); err != nil {
			return nil, err
		}
	}

	rep := &ObservationReport{
		GeneratedAt:             time.Now().UTC().Format(time.RFC3339),
		BaselineFound:           hasBaseline,
		DriftDetected:           anyDrift,
		PreviousKillswitchState: prevState,
		EffectiveKillswitch:     effectiveState,
		KillswitchTrippedNow:    trippedNow,
		ConsecutiveRejections:   tel.ConsecutiveRejections,
		MaxAllowedRejections:    maxRej,
		Observations:            observations,
	}

	if anyDrift && !opts.DryRun {
		incRel := filepath.ToSlash(filepath.Join(".grc/evidence", fmt.Sprintf("drift-incident-%s.json", time.Now().UTC().Format("20060102T150405Z"))))
		incFull := filepath.Join(repoRoot, incRel)
		if err := os.MkdirAll(filepath.Dir(incFull), 0o755); err == nil {
			if b, merr := json.MarshalIndent(rep, "", "  "); merr == nil {
				_ = os.WriteFile(incFull, append(b, '\n'), 0o644)
				rep.IncidentArtifact = incRel
				incidentPath = incRel
			}
		}
		_ = incidentPath
	}

	return rep, nil
}

// ResetKillswitch restores `.grc/vision.yaml` killswitch.state to `active`, clears consecutive
// agent rejections, optionally refreshes `drift-baseline.json`, and writes an immutable incident receipt.
func ResetKillswitch(repoRoot string, actor string, incidentNote string, refreshBaseline bool) (*ResetReceipt, error) {
	note := strings.TrimSpace(incidentNote)
	if note == "" {
		return nil, fmt.Errorf("resetting a tripped killswitch requires a non-empty `--reason \"<incident note>\"`")
	}
	if strings.TrimSpace(actor) == "" {
		actor = "human-maintainer"
	}

	if err := setVisionKillswitchState(repoRoot, core.KillswitchActive); err != nil {
		return nil, err
	}

	// Reset consecutive agent rejections counter while preserving historical event log
	telPath := filepath.Join(repoRoot, TelemetryRelPath)
	if _, err := os.Stat(telPath); err == nil {
		tel := loadTelemetryOrDefault(telPath)
		tel.ConsecutiveRejections = 0
		tel.Events = append(tel.Events, TelemetryEvent{
			Timestamp: time.Now().UTC().Format(time.RFC3339),
			Outcome:   "reset",
			Reason:    fmt.Sprintf("killswitch reset by %s: %s", actor, note),
		})
		if b, merr := json.MarshalIndent(tel, "", "  "); merr == nil {
			_ = os.WriteFile(telPath, append(b, '\n'), 0o644)
		}
	}

	if refreshBaseline {
		if _, err := SaveBaseline(repoRoot, ""); err != nil {
			return nil, err
		}
	}

	nowUTC := time.Now().UTC()
	relReceipt := filepath.ToSlash(filepath.Join(".grc/evidence", fmt.Sprintf("reset-%s.json", nowUTC.Format("20060102T150405Z"))))
	receipt := &ResetReceipt{
		ResetAt:           nowUTC.Format(time.RFC3339),
		Actor:             actor,
		IncidentNote:      note,
		BaselineRefreshed: refreshBaseline,
		ReceiptPath:       relReceipt,
	}

	fullReceipt := filepath.Join(repoRoot, relReceipt)
	if err := os.MkdirAll(filepath.Dir(fullReceipt), 0o755); err != nil {
		return nil, err
	}
	b, _ := json.MarshalIndent(receipt, "", "  ")
	if err := os.WriteFile(fullReceipt, append(b, '\n'), 0o644); err != nil {
		return nil, err
	}
	return receipt, nil
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

func setVisionKillswitchState(repoRoot string, newState core.KillswitchState) error {
	visionPath := filepath.Join(repoRoot, ".grc", "vision.yaml")
	raw, err := os.ReadFile(visionPath)
	if err != nil {
		return err
	}

	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return err
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("unexpected YAML structure in %s", visionPath)
	}
	root := doc.Content[0]

	var ksNode *yaml.Node
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value == "killswitch" && root.Content[i+1].Kind == yaml.MappingNode {
			ksNode = root.Content[i+1]
			break
		}
	}
	if ksNode == nil {
		ksNode = &yaml.Node{Kind: yaml.MappingNode}
		root.Content = append(root.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Value: "killswitch"},
			ksNode,
		)
	}

	updated := false
	for i := 0; i+1 < len(ksNode.Content); i += 2 {
		if ksNode.Content[i].Value == "state" {
			ksNode.Content[i+1].Value = string(newState)
			updated = true
			break
		}
	}
	if !updated {
		ksNode.Content = append(ksNode.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Value: "state"},
			&yaml.Node{Kind: yaml.ScalarNode, Value: string(newState)},
		)
	}

	var buf strings.Builder
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		_ = enc.Close()
		return err
	}
	if err := enc.Close(); err != nil {
		return err
	}
	return os.WriteFile(visionPath, []byte(buf.String()), 0o644)
}

func collectManifestDigests(repoRoot string) map[string]string {
	out := make(map[string]string)
	for _, rel := range trackedDependencyManifests {
		full := filepath.Join(repoRoot, rel)
		if sum, err := core.SHA256File(full); err == nil {
			out[rel] = sum
		}
	}
	return out
}

func collectGovernanceHashes(repoRoot string) (map[string]string, error) {
	out := make(map[string]string)
	for _, sub := range []string{".grc/obligations", ".grc/controls", ".grc/policies"} {
		dir := filepath.Join(repoRoot, sub)
		entries, err := os.ReadDir(dir)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, err
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			ext := strings.ToLower(filepath.Ext(e.Name()))
			if ext != ".yaml" && ext != ".yml" {
				continue
			}
			rel := filepath.ToSlash(filepath.Join(sub, e.Name()))
			sum, err := core.SHA256File(filepath.Join(repoRoot, rel))
			if err != nil {
				return nil, err
			}
			out[rel] = sum
		}
	}
	return out, nil
}

func parseGoModDirectModules(goModPath string) []string {
	raw, err := os.ReadFile(goModPath)
	if err != nil {
		return nil
	}
	set := make(map[string]struct{})
	inRequireBlock := false
	for _, rawLine := range strings.Split(string(raw), "\n") {
		line := strings.TrimSpace(rawLine)
		if strings.Contains(line, "// indirect") {
			continue
		}
		if idx := strings.Index(line, "//"); idx != -1 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "require (") || line == "require(" {
			inRequireBlock = true
			continue
		}
		if inRequireBlock && line == ")" {
			inRequireBlock = false
			continue
		}
		if strings.HasPrefix(line, "require ") {
			fields := strings.Fields(strings.TrimPrefix(line, "require "))
			if len(fields) >= 2 {
				set[fields[0]+"@"+fields[1]] = struct{}{}
			}
			continue
		}
		if inRequireBlock {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				set[fields[0]+"@"+fields[1]] = struct{}{}
			}
		}
	}
	out := make([]string, 0, len(set))
	for m := range set {
		out = append(out, m)
	}
	sort.Strings(out)
	return out
}

func parseSBOMPackages(path string) ([]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc struct {
		// CycloneDX
		Components []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"components"`
		// SPDX
		Packages []struct {
			Name        string `json:"name"`
			VersionInfo string `json:"versionInfo"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("invalid SBOM JSON '%s': %w", path, err)
	}
	set := make(map[string]struct{})
	for _, c := range doc.Components {
		if c.Name != "" {
			set[c.Name+"@"+c.Version] = struct{}{}
		}
	}
	for _, p := range doc.Packages {
		if p.Name != "" {
			set[p.Name+"@"+p.VersionInfo] = struct{}{}
		}
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out, nil
}

func inspectIaCDriftReport(path string) (bool, string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return false, "", err
	}
	var doc struct {
		DriftDetected   *bool `json:"drift_detected"`
		ResourceChanges []struct {
			Address string `json:"address"`
			Change  struct {
				Actions []string `json:"actions"`
			} `json:"change"`
		} `json:"resource_changes"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return false, "", fmt.Errorf("invalid IaC JSON report '%s': %w", path, err)
	}
	if doc.DriftDetected != nil {
		if *doc.DriftDetected {
			return true, "Cloud/IaC drift report flagged drift_detected=true.", nil
		}
		return false, "Cloud/IaC drift report confirmed zero drift.", nil
	}

	// Terraform `terraform show -json <planfile>` format
	var driftedResources []string
	for _, rc := range doc.ResourceChanges {
		for _, act := range rc.Change.Actions {
			if act != "no-op" && act != "read" {
				driftedResources = append(driftedResources, fmt.Sprintf("%s (%s)", rc.Address, act))
				break
			}
		}
	}
	if len(driftedResources) > 0 {
		return true, fmt.Sprintf("Terraform plan detected %d drifted resource(s): %s", len(driftedResources), strings.Join(driftedResources, ", ")), nil
	}
	return false, "Terraform plan confirmed zero infrastructure drift.", nil
}

func readBaseline(repoRoot string) (*DriftBaseline, bool, error) {
	p := filepath.Join(repoRoot, BaselineRelPath)
	raw, err := os.ReadFile(p)
	if os.IsNotExist(err) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	var bl DriftBaseline
	if err := json.Unmarshal(raw, &bl); err != nil {
		return nil, false, fmt.Errorf("invalid %s: %w", BaselineRelPath, err)
	}
	return &bl, true, nil
}

func loadTelemetryOrDefault(path string) *AgentTelemetry {
	raw, err := os.ReadFile(path)
	if err != nil {
		return &AgentTelemetry{Version: 1, Events: []TelemetryEvent{}}
	}
	var tel AgentTelemetry
	if json.Unmarshal(raw, &tel) != nil {
		return &AgentTelemetry{Version: 1, Events: []TelemetryEvent{}}
	}
	if tel.Version == 0 {
		tel.Version = 1
	}
	return &tel
}

func diffMapDigests(baseline, current map[string]string) []string {
	var diffs []string
	keys := make(map[string]struct{})
	for k := range baseline {
		keys[k] = struct{}{}
	}
	for k := range current {
		keys[k] = struct{}{}
	}
	sorted := make([]string, 0, len(keys))
	for k := range keys {
		sorted = append(sorted, k)
	}
	sort.Strings(sorted)

	for _, k := range sorted {
		bSum, inBase := baseline[k]
		cSum, inCurr := current[k]
		switch {
		case inBase && !inCurr:
			diffs = append(diffs, fmt.Sprintf("'%s' deleted", k))
		case !inBase && inCurr:
			diffs = append(diffs, fmt.Sprintf("'%s' added", k))
		case bSum != cSum:
			diffs = append(diffs, fmt.Sprintf("'%s' modified", k))
		}
	}
	return diffs
}

func diffAddedStrings(baseline, current []string) []string {
	baseSet := make(map[string]struct{}, len(baseline))
	for _, s := range baseline {
		baseSet[s] = struct{}{}
	}
	var added []string
	for _, s := range current {
		if _, ok := baseSet[s]; !ok {
			added = append(added, s)
		}
	}
	sort.Strings(added)
	return added
}

func resolvePath(repoRoot, p string) string {
	if filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(repoRoot, p)
}

func headSHA(repoRoot string) string {
	out, err := exec.Command("git", "-C", repoRoot, "rev-parse", "HEAD").Output()
	if err != nil {
		return "working-tree"
	}
	return strings.TrimSpace(string(out))
}

func shortCommit(s string) string {
	if len(s) > 8 {
		return s[:8]
	}
	if s == "" {
		return "baseline"
	}
	return s
}
