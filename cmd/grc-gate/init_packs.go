package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/0x1337c0d3/grc-gate/internal/core"
	"github.com/0x1337c0d3/grc-gate/packs"
	"gopkg.in/yaml.v3"
)

func initializeGrcScaffold(repoRoot string, packArg string, force bool) ([]string, error) {
	grcDir := filepath.Join(repoRoot, ".grc")
	if _, err := os.Stat(grcDir); err == nil && !force {
		return nil, fmt.Errorf("'.grc/' already exists at '%s' (pass `--force` to overwrite starter files)", grcDir)
	}

	for _, sub := range []string{"obligations", "controls", "applications", "policies", "evidence"} {
		if err := os.MkdirAll(filepath.Join(grcDir, sub), 0o755); err != nil {
			return nil, err
		}
	}

	if strings.TrimSpace(packArg) == "" {
		packArg = "iso27001,iso42001,soc2,nist"
	}
	var packNames []string
	for _, p := range strings.Split(packArg, ",") {
		norm := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(p)), "-", "")
		if norm != "" {
			packNames = append(packNames, norm)
		}
	}

	installedControlIDs := make(map[string]struct{})
	var written []string

	for _, p := range packNames {
		var filename, embedPath string
		switch p {
		case "iso27001":
			filename = "iso-27001.yaml"
			embedPath = "controls/iso-27001.yaml"
		case "iso42001":
			filename = "iso-42001.yaml"
			embedPath = "controls/iso-42001.yaml"
		case "soc2":
			filename = "soc2.yaml"
			embedPath = "controls/soc2.yaml"
		case "nist":
			filename = "nist.yaml"
			embedPath = "controls/nist.yaml"
		default:
			return nil, fmt.Errorf("unknown starter pack '%s' (supported packs: iso27001, iso42001, soc2, nist)", p)
		}

		raw, err := packs.FS.ReadFile(embedPath)
		if err != nil {
			return nil, err
		}
		var parsed core.ControlsFile
		if err := yaml.Unmarshal(raw, &parsed); err != nil {
			return nil, err
		}
		for _, c := range parsed.Controls {
			installedControlIDs[c.ID] = struct{}{}
		}

		rel := filepath.ToSlash(filepath.Join(".grc/controls", filename))
		if err := os.WriteFile(filepath.Join(repoRoot, rel), raw, 0o644); err != nil {
			return nil, err
		}
		written = append(written, rel)
	}

	for _, item := range []struct {
		filename  string
		embedPath string
	}{
		{"gdpr.yaml", "obligations/gdpr.yaml"},
		{"eu-ai-act.yaml", "obligations/eu-ai-act.yaml"},
	} {
		raw, err := packs.FS.ReadFile(item.embedPath)
		if err != nil {
			return nil, err
		}
		var parsed core.ObligationsFile
		if err := yaml.Unmarshal(raw, &parsed); err != nil {
			return nil, err
		}
		var kept []core.Obligation
		for _, obl := range parsed.Obligations {
			var validCtls []string
			for _, cid := range obl.Controls {
				if _, ok := installedControlIDs[cid]; ok {
					validCtls = append(validCtls, cid)
				}
			}
			if len(validCtls) > 0 {
				obl.Controls = validCtls
				kept = append(kept, obl)
			}
		}
		if len(kept) > 0 {
			parsed.Obligations = kept
			serialized, err := yaml.Marshal(&parsed)
			if err != nil {
				return nil, err
			}
			rel := filepath.ToSlash(filepath.Join(".grc/obligations", item.filename))
			if err := os.WriteFile(filepath.Join(repoRoot, rel), serialized, 0o644); err != nil {
				return nil, err
			}
			written = append(written, rel)
		}
	}

	visionYAML := `version: 1
product_intent: "Define your core product security & architecture intent so coding agents stay aligned."
default_risk_tier: low
invariants:
  - "All security and compliance tests locked in .grc/test-locks.json are immutable without human sign-off."
  - "Changes to authentication, PII boundaries, or .grc/** governance files require a Human-in-the-Loop gate."
killswitch:
  max_consecutive_agent_rejections: 3
  halt_auto_merge_on_drift: true
  state: active
`
	if err := os.WriteFile(filepath.Join(grcDir, "vision.yaml"), []byte(visionYAML), 0o644); err != nil {
		return nil, err
	}
	written = append(written, ".grc/vision.yaml")

	sampleCtl := "ISO27001-A.8.28"
	if _, ok := installedControlIDs[sampleCtl]; !ok {
		for k := range installedControlIDs {
			sampleCtl = k
			break
		}
	}

	appYAML := fmt.Sprintf(`version: 1
application:
  id: app
  name: "Application Workspace"
  components:
    - id: default-source
      description: "Primary application source code"
      paths:
        - "src/**"
        - "internal/**"
        - "cmd/**"
      controls:
        - %s
      enforcement:
        immutable_tests: []
        scanners:
          - "gitleaks"
`, sampleCtl)
	if err := os.WriteFile(filepath.Join(grcDir, "applications/app.yaml"), []byte(appYAML), 0o644); err != nil {
		return nil, err
	}
	written = append(written, ".grc/applications/app.yaml")

	return written, nil
}
