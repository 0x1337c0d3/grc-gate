package core

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/bmatcuk/doublestar/v4"
	"gopkg.in/yaml.v3"
)

type ControlRecord struct {
	Framework string  `json:"framework"`
	Control   Control `json:"control"`
}

type CompiledComponent struct {
	AppID     string
	AppName   string
	Component ApplicationComponent
	Patterns  []string
}

func (cc *CompiledComponent) Matches(relPath string) bool {
	norm := NormalizeRelPath(relPath)
	for _, pat := range cc.Patterns {
		ok, err := doublestar.Match(pat, norm)
		if err == nil && ok {
			return true
		}
	}
	return false
}

type Graph struct {
	GrcDir               string                     `json:"grc_dir"`
	Vision               VisionConfig               `json:"vision"`
	Obligations          map[string]Obligation      `json:"obligations"`
	Controls             map[string]ControlRecord   `json:"controls"`
	Applications         map[string]ApplicationSpec `json:"applications"`
	ControlToObligations map[string][]string        `json:"control_to_obligations"`
	CompiledComponents   []CompiledComponent        `json:"-"`
}

type FileInvariants struct {
	QueriedFiles      []string        `json:"queried_files"`
	EffectiveRiskTier RiskTier        `json:"effective_risk_tier"`
	SandboxReasons    []string        `json:"sandbox_reasons"`
	ProductIntent     string          `json:"product_intent"`
	Invariants        []string        `json:"invariants"`
	Obligations       []Obligation    `json:"obligations"`
	Controls          []ControlRecord `json:"controls"`
	ImmutableTests    []string        `json:"immutable_tests"`
	Scanners          []string        `json:"scanners"`
}

func HardcodedSandboxReason(relPath string) string {
	norm := NormalizeRelPath(relPath)
	if norm == ".grc" || strings.HasPrefix(norm, ".grc/") {
		return fmt.Sprintf("'%s' modifies .grc/** governance definitions (permanently hardcoded high-risk)", norm)
	}
	if norm == ".github" || strings.HasPrefix(norm, ".github/") || norm == ".gitlab-ci.yml" || strings.HasPrefix(norm, ".gitlab/") {
		return fmt.Sprintf("'%s' modifies CI/CD pipeline configuration (permanently hardcoded high-risk)", norm)
	}
	if norm == ".agents" || strings.HasPrefix(norm, ".agents/") {
		return fmt.Sprintf("'%s' modifies .agents/** AI agent governance rules/config (permanently hardcoded high-risk)", norm)
	}
	return ""
}

func LoadGraph(repoRoot string) (*Graph, error) {
	grcDir := filepath.Join(repoRoot, ".grc")
	info, err := os.Stat(grcDir)
	if err != nil || !info.IsDir() {
		return nil, fmt.Errorf("GRC configuration directory not found at '%s' (run `grc-gate init` first)", grcDir)
	}

	visionPath := filepath.Join(grcDir, "vision.yaml")
	visionBytes, err := os.ReadFile(visionPath)
	if err != nil {
		return nil, fmt.Errorf("missing required '.grc/vision.yaml': %w", err)
	}
	vision := DefaultVisionConfig()
	if err := yaml.Unmarshal(visionBytes, &vision); err != nil {
		return nil, fmt.Errorf("parse error in %s: %w", visionPath, err)
	}
	parsedDefaultRisk, err := ParseRiskTier(vision.DefaultRiskTier, false)
	if err != nil {
		return nil, fmt.Errorf("invalid default_risk_tier in %s: %w", visionPath, err)
	}
	vision.DefaultRiskTier = parsedDefaultRisk
	parsedKS, err := ParseKillswitchState(vision.Killswitch.State)
	if err != nil {
		return nil, fmt.Errorf("invalid killswitch.state in %s: %w", visionPath, err)
	}
	vision.Killswitch.State = parsedKS

	controls := make(map[string]ControlRecord)
	ctlFiles, err := listYAMLFiles(filepath.Join(grcDir, "controls"))
	if err != nil {
		return nil, err
	}
	for _, fpath := range ctlFiles {
		raw, err := os.ReadFile(fpath)
		if err != nil {
			return nil, err
		}
		var parsed ControlsFile
		if err := yaml.Unmarshal(raw, &parsed); err != nil {
			return nil, fmt.Errorf("parse error in %s: %w", fpath, err)
		}
		for _, ctl := range parsed.Controls {
			if ctl.DefaultRiskTier == "" {
				ctl.DefaultRiskTier = RiskLow
			} else {
				rt, err := ParseRiskTier(ctl.DefaultRiskTier, false)
				if err != nil {
					return nil, fmt.Errorf("control '%s' in %s: %w", ctl.ID, fpath, err)
				}
				ctl.DefaultRiskTier = rt
			}
			if _, exists := controls[ctl.ID]; exists {
				return nil, fmt.Errorf("duplicate control ID '%s' in %s", ctl.ID, fpath)
			}
			controls[ctl.ID] = ControlRecord{
				Framework: parsed.Framework,
				Control:   ctl,
			}
		}
	}

	obligations := make(map[string]Obligation)
	ctlToOblSet := make(map[string]map[string]struct{})
	oblFiles, err := listYAMLFiles(filepath.Join(grcDir, "obligations"))
	if err != nil {
		return nil, err
	}
	for _, fpath := range oblFiles {
		raw, err := os.ReadFile(fpath)
		if err != nil {
			return nil, err
		}
		var parsed ObligationsFile
		if err := yaml.Unmarshal(raw, &parsed); err != nil {
			return nil, fmt.Errorf("parse error in %s: %w", fpath, err)
		}
		for _, obl := range parsed.Obligations {
			if obl.RiskTier == "" {
				obl.RiskTier = RiskLow
			} else {
				rt, err := ParseRiskTier(obl.RiskTier, false)
				if err != nil {
					return nil, fmt.Errorf("obligation '%s' in %s: %w", obl.ID, fpath, err)
				}
				obl.RiskTier = rt
			}
			if _, exists := obligations[obl.ID]; exists {
				return nil, fmt.Errorf("duplicate obligation ID '%s' in %s", obl.ID, fpath)
			}
			if len(obl.Controls) == 0 {
				return nil, fmt.Errorf("obligation '%s' in %s must map to at least one control", obl.ID, fpath)
			}
			for _, cid := range obl.Controls {
				if _, ok := controls[cid]; !ok {
					return nil, fmt.Errorf("obligation '%s' references unknown control '%s' (in %s)", obl.ID, cid, fpath)
				}
				if ctlToOblSet[cid] == nil {
					ctlToOblSet[cid] = make(map[string]struct{})
				}
				ctlToOblSet[cid][obl.ID] = struct{}{}
			}
			obligations[obl.ID] = obl
		}
	}

	applications := make(map[string]ApplicationSpec)
	var compiled []CompiledComponent
	appFiles, err := listYAMLFiles(filepath.Join(grcDir, "applications"))
	if err != nil {
		return nil, err
	}
	for _, fpath := range appFiles {
		raw, err := os.ReadFile(fpath)
		if err != nil {
			return nil, err
		}
		var parsed ApplicationFile
		if err := yaml.Unmarshal(raw, &parsed); err != nil {
			return nil, fmt.Errorf("parse error in %s: %w", fpath, err)
		}
		app := parsed.Application
		if _, exists := applications[app.ID]; exists {
			return nil, fmt.Errorf("duplicate application ID '%s' in %s", app.ID, fpath)
		}
		seenComp := make(map[string]struct{})
		for _, comp := range app.Components {
			if _, dup := seenComp[comp.ID]; dup {
				return nil, fmt.Errorf("duplicate component ID '%s' in application '%s'", comp.ID, app.ID)
			}
			seenComp[comp.ID] = struct{}{}
			if len(comp.Paths) == 0 {
				return nil, fmt.Errorf("component '%s:%s' must specify at least one path glob", app.ID, comp.ID)
			}
			for _, cid := range comp.Controls {
				if _, ok := controls[cid]; !ok {
					return nil, fmt.Errorf("component '%s:%s' references unknown control '%s' (in %s)", app.ID, comp.ID, cid, fpath)
				}
			}
			if comp.Enforcement.RiskOverride != "" {
				rt, err := ParseRiskTier(comp.Enforcement.RiskOverride, true)
				if err != nil {
					return nil, fmt.Errorf("component '%s:%s' in %s has invalid risk_override: %w", app.ID, comp.ID, fpath, err)
				}
				comp.Enforcement.RiskOverride = rt
			}
			normPatterns := make([]string, 0, len(comp.Paths))
			for _, pat := range comp.Paths {
				np := NormalizeRelPath(pat)
				if !doublestar.ValidatePattern(np) {
					return nil, fmt.Errorf("invalid glob pattern '%s' in component '%s:%s'", pat, app.ID, comp.ID)
				}
				normPatterns = append(normPatterns, np)
			}
			if comp.Enforcement.ImmutableTests == nil {
				comp.Enforcement.ImmutableTests = []string{}
			}
			if comp.Enforcement.Scanners == nil {
				comp.Enforcement.Scanners = []string{}
			}
			compiled = append(compiled, CompiledComponent{
				AppID:     app.ID,
				AppName:   app.Name,
				Component: comp,
				Patterns:  normPatterns,
			})
		}
		applications[app.ID] = app
	}

	ctlToObl := make(map[string][]string, len(ctlToOblSet))
	for cid, set := range ctlToOblSet {
		list := make([]string, 0, len(set))
		for oid := range set {
			list = append(list, oid)
		}
		sort.Strings(list)
		ctlToObl[cid] = list
	}

	return &Graph{
		GrcDir:               grcDir,
		Vision:               vision,
		Obligations:          obligations,
		Controls:             controls,
		Applications:         applications,
		ControlToObligations: ctlToObl,
		CompiledComponents:   compiled,
	}, nil
}

func (g *Graph) InvariantsForFiles(filePaths []string) FileInvariants {
	effectiveRisk := RiskLow
	sandboxReasons := []string{}
	ctlSet := make(map[string]struct{})
	oblSet := make(map[string]struct{})
	testSet := make(map[string]struct{})
	scannerSet := make(map[string]struct{})
	queried := make([]string, 0, len(filePaths))

	if g.Vision.Killswitch.State == KillswitchTripped {
		effectiveRisk = RiskHigh
		sandboxReasons = append(sandboxReasons, "vision.yaml killswitch.state is 'tripped' (all changes escalated to high-risk)")
	}

	for _, raw := range filePaths {
		norm := NormalizeRelPath(raw)
		queried = append(queried, norm)
		reason := HardcodedSandboxReason(norm)
		if reason != "" {
			effectiveRisk = RiskHigh
			sandboxReasons = append(sandboxReasons, reason)
		}

		matchedAny := false
		for i := range g.CompiledComponents {
			cc := &g.CompiledComponents[i]
			if cc.Matches(norm) {
				matchedAny = true
				if cc.Component.Enforcement.RiskOverride != "" {
					effectiveRisk = effectiveRisk.Max(cc.Component.Enforcement.RiskOverride)
				}
				for _, t := range cc.Component.Enforcement.ImmutableTests {
					testSet[NormalizeRelPath(t)] = struct{}{}
				}
				for _, s := range cc.Component.Enforcement.Scanners {
					scannerSet[s] = struct{}{}
				}
				for _, cid := range cc.Component.Controls {
					ctlSet[cid] = struct{}{}
					if rec, ok := g.Controls[cid]; ok {
						effectiveRisk = effectiveRisk.Max(rec.Control.DefaultRiskTier)
					}
					for _, oid := range g.ControlToObligations[cid] {
						oblSet[oid] = struct{}{}
						if obl, ok := g.Obligations[oid]; ok {
							effectiveRisk = effectiveRisk.Max(obl.RiskTier)
						}
					}
				}
			}
		}

		if !matchedAny && reason == "" {
			effectiveRisk = effectiveRisk.Max(g.Vision.DefaultRiskTier)
		}
	}

	oblIDs := sortedKeys(oblSet)
	obls := make([]Obligation, 0, len(oblIDs))
	for _, id := range oblIDs {
		if o, ok := g.Obligations[id]; ok {
			obls = append(obls, o)
		}
	}

	ctlIDs := sortedKeys(ctlSet)
	ctls := make([]ControlRecord, 0, len(ctlIDs))
	for _, id := range ctlIDs {
		if c, ok := g.Controls[id]; ok {
			ctls = append(ctls, c)
		}
	}

	return FileInvariants{
		QueriedFiles:      queried,
		EffectiveRiskTier: effectiveRisk,
		SandboxReasons:    sandboxReasons,
		ProductIntent:     g.Vision.ProductIntent,
		Invariants:        g.Vision.Invariants,
		Obligations:       obls,
		Controls:          ctls,
		ImmutableTests:    sortedKeys(testSet),
		Scanners:          sortedKeys(scannerSet),
	}
}

func listYAMLFiles(dir string) ([]string, error) {
	if _, err := os.Stat(dir); os.IsNotExist(err) {
		return nil, nil
	}
	var files []string
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		if ext == ".yaml" || ext == ".yml" {
			files = append(files, path)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	return files, nil
}

func sortedKeys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
