package core

import (
	"fmt"
	"strings"
)

type TriggeredComponentSummary struct {
	ApplicationID string   `json:"application_id"`
	ComponentID   string   `json:"component_id"`
	MatchedFiles  []string `json:"matched_files"`
	Controls      []string `json:"controls"`
}

type TriggeredControlSummary struct {
	ID              string   `json:"id"`
	Framework       string   `json:"framework"`
	Title           string   `json:"title"`
	DefaultRiskTier RiskTier `json:"default_risk_tier"`
	ReviewPass      string   `json:"review_pass,omitempty"`
}

type TriggeredObligationSummary struct {
	ID        string   `json:"id"`
	Authority string   `json:"authority"`
	Summary   string   `json:"summary"`
	RiskTier  RiskTier `json:"risk_tier"`
}

type ChangePlan struct {
	BaseRef               string                       `json:"base_ref,omitempty"`
	ChangedFiles          []string                     `json:"changed_files"`
	RiskTier              RiskTier                     `json:"risk_tier"`
	Routing               RoutingDecision              `json:"routing"`
	RiskReasons           []string                     `json:"risk_reasons"`
	KillswitchState       KillswitchState              `json:"killswitch_state"`
	TriggeredComponents   []TriggeredComponentSummary  `json:"triggered_components"`
	TriggeredControls     []TriggeredControlSummary    `json:"triggered_controls"`
	TriggeredObligations  []TriggeredObligationSummary `json:"triggered_obligations"`
	RequiredScanners      []string                     `json:"required_scanners"`
	RequiredReviewPasses  []string                     `json:"required_review_passes"`
	ImmutableTestsInScope []string                     `json:"immutable_tests_in_scope"`
	TouchedImmutableTests []string                     `json:"touched_immutable_tests"`
	UnmappedFiles         []string                     `json:"unmapped_files"`
}

func ComputePlan(repoRoot string, g *Graph, scope DiffScope) (*ChangePlan, error) {
	var baseRef string
	if scope.Staged {
		baseRef = ResolveBaseRef(repoRoot, "HEAD")
	} else {
		baseRef = ResolveBaseRef(repoRoot, scope.Base)
	}
	changed, err := CollectChangedFiles(repoRoot, scope)
	if err != nil {
		return nil, err
	}
	return EvaluateFiles(g, baseRef, changed), nil
}

func EvaluateFiles(g *Graph, baseRef string, changedFiles []string) *ChangePlan {
	normFiles := make([]string, 0, len(changedFiles))
	for _, f := range changedFiles {
		normFiles = append(normFiles, NormalizeRelPath(f))
	}

	riskTier := RiskLow
	reasonSet := make(map[string]struct{})

	if g.Vision.Killswitch.State == KillswitchTripped {
		riskTier = RiskHigh
		reasonSet["killswitch.state is 'tripped' in .grc/vision.yaml (auto-merge suspended)"] = struct{}{}
	}

	declaredTests := CollectDeclaredImmutableTests(g)
	touchedLockedSet := make(map[string]struct{})

	for _, f := range normFiles {
		if reason := HardcodedSandboxReason(f); reason != "" {
			riskTier = RiskHigh
			reasonSet[reason] = struct{}{}
		}
		if ctls, ok := declaredTests[f]; ok {
			riskTier = RiskHigh
			touchedLockedSet[f] = struct{}{}
			reasonSet[fmt.Sprintf("'%s' is a SHA-256 locked immutable compliance test for [%s]", f, strings.Join(ctls, ", "))] = struct{}{}
		}
	}

	triggeredComponents := []TriggeredComponentSummary{}
	ctlSet := make(map[string]struct{})
	oblSet := make(map[string]struct{})
	scannerSet := make(map[string]struct{})
	passSet := make(map[string]struct{})
	testsInScopeSet := make(map[string]struct{})
	mappedSet := make(map[string]struct{})

	for i := range g.CompiledComponents {
		cc := &g.CompiledComponents[i]
		var matched []string
		for _, f := range normFiles {
			if cc.Matches(f) {
				matched = append(matched, f)
			}
		}
		if len(matched) == 0 {
			continue
		}
		for _, m := range matched {
			mappedSet[m] = struct{}{}
		}

		if cc.Component.Enforcement.RiskOverride == RiskHigh {
			riskTier = RiskHigh
			reasonSet[fmt.Sprintf("component '%s:%s' specifies risk_override: high", cc.AppID, cc.Component.ID)] = struct{}{}
		}
		for _, s := range cc.Component.Enforcement.Scanners {
			scannerSet[s] = struct{}{}
		}
		for _, t := range cc.Component.Enforcement.ImmutableTests {
			testsInScopeSet[NormalizeRelPath(t)] = struct{}{}
		}

		for _, cid := range cc.Component.Controls {
			ctlSet[cid] = struct{}{}
			if rec, ok := g.Controls[cid]; ok {
				if rec.Control.DefaultRiskTier == RiskHigh {
					riskTier = RiskHigh
					reasonSet[fmt.Sprintf("control '%s' (%s) has default_risk_tier: high", rec.Control.ID, rec.Control.Title)] = struct{}{}
				}
				if rec.Control.ReviewPass != "" {
					passSet[rec.Control.ReviewPass] = struct{}{}
				}
			}
			for _, oid := range g.ControlToObligations[cid] {
				oblSet[oid] = struct{}{}
				if obl, ok := g.Obligations[oid]; ok && obl.RiskTier == RiskHigh {
					riskTier = RiskHigh
					reasonSet[fmt.Sprintf("obligation '%s' (%s) requires risk_tier: high", obl.ID, obl.Authority)] = struct{}{}
				}
			}
		}

		triggeredComponents = append(triggeredComponents, TriggeredComponentSummary{
			ApplicationID: cc.AppID,
			ComponentID:   cc.Component.ID,
			MatchedFiles:  matched,
			Controls:      cc.Component.Controls,
		})
	}

	unmapped := []string{}
	for _, f := range normFiles {
		if _, ok := mappedSet[f]; !ok && HardcodedSandboxReason(f) == "" {
			unmapped = append(unmapped, f)
		}
	}
	if len(unmapped) > 0 && g.Vision.DefaultRiskTier == RiskHigh {
		riskTier = RiskHigh
		reasonSet[fmt.Sprintf("%d unmapped file(s) escalated by vision.yaml default_risk_tier: high", len(unmapped))] = struct{}{}
	}

	ctlIDs := sortedKeys(ctlSet)
	triggeredControls := make([]TriggeredControlSummary, 0, len(ctlIDs))
	for _, cid := range ctlIDs {
		if rec, ok := g.Controls[cid]; ok {
			triggeredControls = append(triggeredControls, TriggeredControlSummary{
				ID:              rec.Control.ID,
				Framework:       rec.Framework,
				Title:           rec.Control.Title,
				DefaultRiskTier: rec.Control.DefaultRiskTier,
				ReviewPass:      rec.Control.ReviewPass,
			})
		}
	}

	oblIDs := sortedKeys(oblSet)
	triggeredObligations := make([]TriggeredObligationSummary, 0, len(oblIDs))
	for _, oid := range oblIDs {
		if obl, ok := g.Obligations[oid]; ok {
			triggeredObligations = append(triggeredObligations, TriggeredObligationSummary{
				ID:        obl.ID,
				Authority: obl.Authority,
				Summary:   obl.Summary,
				RiskTier:  obl.RiskTier,
			})
		}
	}

	return &ChangePlan{
		BaseRef:               baseRef,
		ChangedFiles:          normFiles,
		RiskTier:              riskTier,
		Routing:               RoutingFromRisk(riskTier),
		RiskReasons:           sortedKeys(reasonSet),
		KillswitchState:       g.Vision.Killswitch.State,
		TriggeredComponents:   triggeredComponents,
		TriggeredControls:     triggeredControls,
		TriggeredObligations:  triggeredObligations,
		RequiredScanners:      sortedKeys(scannerSet),
		RequiredReviewPasses:  sortedKeys(passSet),
		ImmutableTestsInScope: sortedKeys(testsInScopeSet),
		TouchedImmutableTests: sortedKeys(touchedLockedSet),
		UnmappedFiles:         unmapped,
	}
}
