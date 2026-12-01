package observer

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0x1337c0d3/grc-gate/internal/core"
)

func setupObserverRepo(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for _, sub := range []string{".grc/obligations", ".grc/controls", ".grc/applications", ".grc/policies", ".grc/evidence", "src/ui"} {
		if err := os.MkdirAll(filepath.Join(root, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	_ = os.WriteFile(filepath.Join(root, ".grc/vision.yaml"), []byte(`version: 1
product_intent: "Drift test service"
default_risk_tier: low
invariants:
  - "No unapproved dependencies."
killswitch:
  max_consecutive_agent_rejections: 3
  halt_auto_merge_on_drift: true
  state: active
`), 0o644)

	_ = os.WriteFile(filepath.Join(root, ".grc/controls/iso.yaml"), []byte(`version: 1
framework: "ISO 27001"
controls:
  - id: ISO27001-A.8.28
    title: "Secure Coding"
    objective: "Secure code"
    default_risk_tier: low
`), 0o644)

	_ = os.WriteFile(filepath.Join(root, ".grc/applications/app.yaml"), []byte(`version: 1
application:
  id: demo
  name: "Demo"
  components:
    - id: ui
      description: "UI"
      paths: ["src/ui/**"]
      controls: ["ISO27001-A.8.28"]
`), 0o644)

	_ = os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example.com/demo\n\ngo 1.24\n\nrequire (\n\tgopkg.in/yaml.v3 v3.0.1\n)\n"), 0o644)
	return root
}

func TestDependencyAndBehavioralDriftTripsKillswitchAndResetRestoresActive(t *testing.T) {
	root := setupObserverRepo(t)

	// 1. Save initial clean baseline
	if _, err := SaveBaseline(root, ""); err != nil {
		t.Fatal(err)
	}
	g, err := core.LoadGraph(root)
	if err != nil {
		t.Fatal(err)
	}
	cleanRep, err := Evaluate(root, g, ObserveOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if cleanRep.DriftDetected || cleanRep.EffectiveKillswitch != core.KillswitchActive {
		t.Fatalf("expected clean baseline to stay active, got %+v", cleanRep)
	}

	// 2. Agent sneaks an unapproved dependency into go.mod -> trips killswitch!
	_ = os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example.com/demo\n\ngo 1.24\n\nrequire (\n\tgopkg.in/yaml.v3 v3.0.1\n\tgithub.com/shadow/unapproved v0.9.0\n)\n"), 0o644)

	driftRep, err := Evaluate(root, g, ObserveOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !driftRep.DriftDetected || !driftRep.KillswitchTrippedNow || driftRep.EffectiveKillswitch != core.KillswitchTripped {
		t.Fatalf("expected dependency drift to trip killswitch, got %+v", driftRep)
	}
	foundShadowMod := false
	for _, obs := range driftRep.Observations {
		if strings.Contains(obs.Details, "github.com/shadow/unapproved@v0.9.0") {
			foundShadowMod = true
		}
	}
	if !foundShadowMod {
		t.Fatalf("expected exact unapproved module name in observation details, got %+v", driftRep.Observations)
	}

	// Reload graph and confirm low-risk UI change is now suspended & escalated to HumanGate!
	trippedGraph, err := core.LoadGraph(root)
	if err != nil {
		t.Fatal(err)
	}
	uiPlan := core.EvaluateFiles(trippedGraph, "", []string{"src/ui/view.go"})
	if uiPlan.RiskTier != core.RiskHigh || uiPlan.Routing != core.RoutingHumanGate {
		t.Fatalf("expected tripped killswitch to suspend low-risk auto-merge, got %s/%s", uiPlan.RiskTier, uiPlan.Routing)
	}

	// 3. Human maintainer approves the new baseline and resets the killswitch with an incident note!
	receipt, err := ResetKillswitch(root, "peter@onereddog.com.au", "Approved shadow module after security review", true)
	if err != nil {
		t.Fatal(err)
	}
	if !receipt.BaselineRefreshed {
		t.Fatalf("expected baseline refresh on reset")
	}

	// 4. Simulate 3 consecutive agent rejections -> behavioral drift trips killswitch again!
	for i := 1; i <= 3; i++ {
		if _, err := RecordAgentOutcome(root, false, true, "attempted edit to .grc/vision.yaml"); err != nil {
			t.Fatal(err)
		}
	}
	resetGraph, err := core.LoadGraph(root)
	if err != nil {
		t.Fatal(err)
	}
	behavRep, err := Evaluate(root, resetGraph, ObserveOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !behavRep.DriftDetected || behavRep.EffectiveKillswitch != core.KillswitchTripped {
		t.Fatalf("expected 3 consecutive agent rejections to trip killswitch, got %+v", behavRep)
	}
}
