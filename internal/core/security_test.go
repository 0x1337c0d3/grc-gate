package core

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestNormalizeRelPathAndHardcodedSandboxRejectsTraversalAndAgents(t *testing.T) {
	cases := []struct {
		raw      string
		wantNorm string
		sandbox  bool
	}{
		{"foo/../.grc/vision.yaml", ".grc/vision.yaml", true},
		{"/.grc/vision.yaml", ".grc/vision.yaml", true},
		{"./a/b/../../.github/workflows/ci.yml", ".github/workflows/ci.yml", true},
		{".agents/rules/grc-sdlc.md", ".agents/rules/grc-sdlc.md", true},
		{"./src/app/main.go", "src/app/main.go", false},
	}

	for _, tc := range cases {
		got := NormalizeRelPath(tc.raw)
		if got != tc.wantNorm {
			t.Errorf("NormalizeRelPath(%q) = %q, want %q", tc.raw, got, tc.wantNorm)
		}
		reason := HardcodedSandboxReason(tc.raw)
		if tc.sandbox && reason == "" {
			t.Errorf("expected HardcodedSandboxReason(%q) to be non-empty", tc.raw)
		}
		if !tc.sandbox && reason != "" {
			t.Errorf("expected HardcodedSandboxReason(%q) to be empty, got %q", tc.raw, reason)
		}
	}
}

func TestLoadGraphRejectsInvalidRiskTiersAndKillswitchState(t *testing.T) {
	makeBase := func(t *testing.T) string {
		t.Helper()
		root := t.TempDir()
		for _, sub := range []string{".grc/obligations", ".grc/controls", ".grc/applications"} {
			if err := os.MkdirAll(filepath.Join(root, sub), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		_ = os.WriteFile(filepath.Join(root, ".grc/vision.yaml"), []byte("version: 1\nproduct_intent: test\ndefault_risk_tier: low\nkillswitch:\n  state: active\n"), 0o644)
		_ = os.WriteFile(filepath.Join(root, ".grc/controls/c.yaml"), []byte("version: 1\nframework: test\ncontrols:\n  - id: C1\n    title: T\n    objective: O\n    default_risk_tier: low\n"), 0o644)
		return root
	}

	// Invalid vision default_risk_tier
	r1 := makeBase(t)
	_ = os.WriteFile(filepath.Join(r1, ".grc/vision.yaml"), []byte("version: 1\nproduct_intent: test\ndefault_risk_tier: HIGH\n"), 0o644)
	if _, err := LoadGraph(r1); err == nil {
		t.Fatal("expected error for invalid vision default_risk_tier 'HIGH'")
	}

	// Invalid killswitch state
	r2 := makeBase(t)
	_ = os.WriteFile(filepath.Join(r2, ".grc/vision.yaml"), []byte("version: 1\nproduct_intent: test\ndefault_risk_tier: low\nkillswitch:\n  state: disabled\n"), 0o644)
	if _, err := LoadGraph(r2); err == nil {
		t.Fatal("expected error for invalid killswitch state 'disabled'")
	}

	// Invalid component risk_override
	r3 := makeBase(t)
	_ = os.WriteFile(filepath.Join(r3, ".grc/applications/app.yaml"), []byte("version: 1\napplication:\n  id: app\n  name: App\n  components:\n    - id: c\n      paths: [\"src/**\"]\n      controls: [\"C1\"]\n      enforcement:\n        risk_override: critical\n"), 0o644)
	if _, err := LoadGraph(r3); err == nil {
		t.Fatal("expected error for invalid risk_override 'critical'")
	}
}

func TestVerifyTestLocksCatchesRemovedImmutableTestsDeclaration(t *testing.T) {
	root := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", root}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}

	for _, sub := range []string{".grc/controls", ".grc/applications", "tests"} {
		if err := os.MkdirAll(filepath.Join(root, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(root, ".grc/vision.yaml"), []byte("version: 1\nproduct_intent: test\ndefault_risk_tier: low\n"), 0o644)
	_ = os.WriteFile(filepath.Join(root, ".grc/controls/c.yaml"), []byte("version: 1\nframework: test\ncontrols:\n  - id: C1\n    title: T\n    objective: O\n    default_risk_tier: high\n"), 0o644)
	_ = os.WriteFile(filepath.Join(root, ".grc/applications/app.yaml"), []byte("version: 1\napplication:\n  id: app\n  name: App\n  components:\n    - id: c\n      paths: [\"src/**\"]\n      controls: [\"C1\"]\n      enforcement:\n        immutable_tests: [\"tests/sec_test.go\"]\n"), 0o644)
	_ = os.WriteFile(filepath.Join(root, "tests/sec_test.go"), []byte("package tests\n// strict security test\n"), 0o644)

	g, err := LoadGraph(root)
	if err != nil {
		t.Fatal(err)
	}
	lf, err := ComputeTestLocks(root, g)
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteTestLocks(root, lf); err != nil {
		t.Fatal(err)
	}

	run("init", "-b", "main")
	run("config", "user.email", "test@example.com")
	run("config", "user.name", "Test")
	run("add", ".")
	run("commit", "-m", "initial locked state")

	// Attack: remove immutable_tests declaration from app.yaml AND weaken tests/sec_test.go
	// while leaving .grc/test-locks.json untouched.
	_ = os.WriteFile(filepath.Join(root, ".grc/applications/app.yaml"), []byte("version: 1\napplication:\n  id: app\n  name: App\n  components:\n    - id: c\n      paths: [\"src/**\"]\n      controls: [\"C1\"]\n      enforcement:\n        immutable_tests: []\n"), 0o644)
	_ = os.WriteFile(filepath.Join(root, "tests/sec_test.go"), []byte("package tests\n// weakened!\n"), 0o644)

	g2, err := LoadGraph(root)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := VerifyTestLocks(root, g2, "main", "")
	if err != nil {
		t.Fatal(err)
	}
	if rep.Passed {
		t.Fatal("expected VerifyTestLocks to fail when immutable_tests was cleared and locked test was tampered")
	}
	found := false
	for _, v := range rep.Violations {
		if strings.Contains(v.Path, "tests/sec_test.go") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected violation referencing tests/sec_test.go, got %+v", rep.Violations)
	}
}
