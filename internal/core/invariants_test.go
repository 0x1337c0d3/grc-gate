package core

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func writeFixtureRepo(t *testing.T, root string, killswitchState string) {
	t.Helper()
	for _, sub := range []string{
		".grc/obligations",
		".grc/controls",
		".grc/applications",
		"src/ui",
		"src/auth",
		"tests/security",
	} {
		if err := os.MkdirAll(filepath.Join(root, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	vision := fmt.Sprintf(`version: 1
product_intent: "Zero-trust service"
default_risk_tier: low
invariants:
  - "Never weaken security tests."
killswitch:
  max_consecutive_agent_rejections: 3
  halt_auto_merge_on_drift: true
  state: %s
`, killswitchState)
	if err := os.WriteFile(filepath.Join(root, ".grc/vision.yaml"), []byte(vision), 0o644); err != nil {
		t.Fatal(err)
	}

	controls := `version: 1
framework: "ISO/IEC 27001:2022"
controls:
  - id: ISO27001-A.8.5
    title: "Secure Authentication"
    objective: "Enforce strong authentication."
    default_risk_tier: high
    review_pass: iso27001-access-control
  - id: ISO27001-A.8.28
    title: "Secure Coding"
    objective: "Apply secure coding practices."
    default_risk_tier: low
    review_pass: iso27001-security
`
	if err := os.WriteFile(filepath.Join(root, ".grc/controls/iso-27001.yaml"), []byte(controls), 0o644); err != nil {
		t.Fatal(err)
	}

	obligations := `version: 1
obligations:
  - id: OBL-GDPR-32
    authority: "EU GDPR Art. 32"
    summary: "Security of personal data processing."
    risk_tier: high
    controls:
      - ISO27001-A.8.5
`
	if err := os.WriteFile(filepath.Join(root, ".grc/obligations/gdpr.yaml"), []byte(obligations), 0o644); err != nil {
		t.Fatal(err)
	}

	app := `version: 1
application:
  id: demo-app
  name: "Demo Service"
  components:
    - id: ui-frontend
      description: "Low-risk UI views"
      paths: ["src/ui/**"]
      controls: ["ISO27001-A.8.28"]
      enforcement:
        scanners: ["gitleaks"]
    - id: auth-module
      description: "High-risk authentication boundary"
      paths: ["src/auth/**"]
      controls: ["ISO27001-A.8.5"]
      enforcement:
        immutable_tests:
          - "tests/security/auth_test.go"
        scanners: ["gitleaks", "semgrep"]
`
	if err := os.WriteFile(filepath.Join(root, ".grc/applications/app.yaml"), []byte(app), 0o644); err != nil {
		t.Fatal(err)
	}

	testSrc := "package security\nimport \"testing\"\nfunc TestRejectsUnauthenticated(t *testing.T) {}\n"
	if err := os.WriteFile(filepath.Join(root, "tests/security/auth_test.go"), []byte(testSrc), 0o644); err != nil {
		t.Fatal(err)
	}
}

func gitInitAndCommitMain(t *testing.T, root string) {
	t.Helper()
	cmds := [][]string{
		{"init", "-b", "main"},
		{"config", "user.email", "test@example.com"},
		{"config", "user.name", "GRC Test"},
		{"add", "."},
		{"commit", "-m", "initial baseline"},
	}
	for _, args := range cmds {
		full := append([]string{"-C", root}, args...)
		if out, err := exec.Command("git", full...).CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v (%s)", args, err, string(out))
		}
	}
}

func TestFailsFastWhenObligationReferencesUnknownControl(t *testing.T) {
	root := t.TempDir()
	writeFixtureRepo(t, root, "active")

	broken := `version: 1
obligations:
  - id: OBL-BROKEN-1
    authority: "Broken Reg"
    summary: "Points to missing control"
    risk_tier: high
    controls: ["NON_EXISTENT_CONTROL"]
`
	if err := os.WriteFile(filepath.Join(root, ".grc/obligations/broken.yaml"), []byte(broken), 0o644); err != nil {
		t.Fatal(err)
	}

	_, err := LoadGraph(root)
	if err == nil || !strings.Contains(err.Error(), "NON_EXISTENT_CONTROL") {
		t.Fatalf("expected unknown control validation error, got %v", err)
	}
}

func TestClassifiesLowVsHighRiskAndEnforcesHardcodedSandboxes(t *testing.T) {
	root := t.TempDir()
	writeFixtureRepo(t, root, "active")
	g, err := LoadGraph(root)
	if err != nil {
		t.Fatal(err)
	}

	lowPlan := EvaluateFiles(g, "", []string{"src/ui/button.go"})
	if lowPlan.RiskTier != RiskLow || lowPlan.Routing != RoutingAgentMerge {
		t.Fatalf("expected low/agent_merge, got %s/%s", lowPlan.RiskTier, lowPlan.Routing)
	}

	authPlan := EvaluateFiles(g, "", []string{"src/auth/jwt.go"})
	if authPlan.RiskTier != RiskHigh || authPlan.Routing != RoutingHumanGate {
		t.Fatalf("expected high/human_gate, got %s/%s", authPlan.RiskTier, authPlan.Routing)
	}
	if len(authPlan.TriggeredObligations) != 1 || authPlan.TriggeredObligations[0].ID != "OBL-GDPR-32" {
		t.Fatalf("expected OBL-GDPR-32, got %+v", authPlan.TriggeredObligations)
	}

	for _, protected := range []string{".grc/vision.yaml", ".github/workflows/ci.yml"} {
		sb := EvaluateFiles(g, "", []string{protected})
		if sb.RiskTier != RiskHigh || sb.Routing != RoutingHumanGate {
			t.Fatalf("%s must always trigger High/HumanGate, got %s/%s", protected, sb.RiskTier, sb.Routing)
		}
	}
}

func TestTrippedKillswitchEscalatesLowRiskToHumanGate(t *testing.T) {
	root := t.TempDir()
	writeFixtureRepo(t, root, "tripped")
	g, err := LoadGraph(root)
	if err != nil {
		t.Fatal(err)
	}

	plan := EvaluateFiles(g, "", []string{"src/ui/button.go"})
	if plan.RiskTier != RiskHigh || plan.Routing != RoutingHumanGate {
		t.Fatalf("expected tripped killswitch to escalate to high/human_gate, got %s/%s", plan.RiskTier, plan.Routing)
	}
}

func TestRejectsWeakenedTestAndRejectsSilentLockfileRewriteAgainstMain(t *testing.T) {
	root := t.TempDir()
	writeFixtureRepo(t, root, "active")
	g, err := LoadGraph(root)
	if err != nil {
		t.Fatal(err)
	}

	locks, err := ComputeTestLocks(root, g)
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteTestLocks(root, locks); err != nil {
		t.Fatal(err)
	}
	gitInitAndCommitMain(t, root)

	clean, err := VerifyTestLocks(root, g, "main", "")
	if err != nil || !clean.Passed || clean.VerifiedCount != 1 {
		t.Fatalf("expected clean baseline to pass, got %+v (err=%v)", clean, err)
	}

	// Agent weakens compliance test without updating lockfile -> rejected!
	if err := os.WriteFile(filepath.Join(root, "tests/security/auth_test.go"), []byte("package security // weakened\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	tampered, err := VerifyTestLocks(root, g, "main", "")
	if err != nil || tampered.Passed {
		t.Fatalf("expected tampered test to fail verification, got %+v", tampered)
	}

	// Even if agent rewrites .grc/test-locks.json, cross-check against `main` still rejects!
	sneakyLocks, err := ComputeTestLocks(root, g)
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteTestLocks(root, sneakyLocks); err != nil {
		t.Fatal(err)
	}
	sneakyReport, err := VerifyTestLocks(root, g, "main", "")
	if err != nil || sneakyReport.Passed {
		t.Fatalf("expected silent lockfile rewrite against main to fail, got %+v", sneakyReport)
	}

	// Explicit human override authorizes intentional update and records OverrideUsed = true
	authorized, err := VerifyTestLocks(root, g, "main", "PR label grc-test-override-approved")
	if err != nil || !authorized.Passed || !authorized.OverrideUsed {
		t.Fatalf("expected explicit human override to pass with OverrideUsed=true, got %+v (err=%v)", authorized, err)
	}
}
