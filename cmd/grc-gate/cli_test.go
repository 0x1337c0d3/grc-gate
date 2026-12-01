package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0x1337c0d3/grc-gate/internal/mcp"
)

func initGitRepo(t *testing.T, root string) {
	t.Helper()
	for _, args := range [][]string{
		{"init", "-b", "main"},
		{"config", "user.email", "ci@example.com"},
		{"config", "user.name", "CI Runner"},
	} {
		full := append([]string{"-C", root}, args...)
		if out, err := exec.Command("git", full...).CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v (%s)", args, err, string(out))
		}
	}
}

func commitAll(t *testing.T, root, msg string) {
	t.Helper()
	for _, args := range [][]string{
		{"add", "."},
		{"commit", "-m", msg},
	} {
		full := append([]string{"-C", root}, args...)
		if out, err := exec.Command("git", full...).CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v (%s)", args, err, string(out))
		}
	}
}

func TestInitSubsetPackAndEnforceCIPRHumanGate(t *testing.T) {
	root := t.TempDir()
	initGitRepo(t, root)

	var out, errBuf bytes.Buffer
	if code := runCLI([]string{"--repo", root, "init", "--pack", "iso27001,iso42001"}, &out, &errBuf); code != 0 {
		t.Fatalf("init failed (code=%d): %s", code, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"--repo", root, "doctor", "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("doctor failed: %s", errBuf.String())
	}
	var doc map[string]any
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil || doc["graph_valid"] != true {
		t.Fatalf("expected graph_valid=true, got %s", out.String())
	}

	commitAll(t, root, "init grc")

	// Modify high-risk .grc/vision.yaml
	visionPath := filepath.Join(root, ".grc/vision.yaml")
	vbytes, _ := os.ReadFile(visionPath)
	_ = os.WriteFile(visionPath, append(vbytes, []byte("# comment\n")...), 0o644)

	unapproved := filepath.Join(root, "pr_unapproved.json")
	_ = os.WriteFile(unapproved, []byte(`{"pull_request": {"number": 12, "labels": []}}`), 0o644)

	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"--repo", root, "verify", "--tests-only", "--ci-event-file", unapproved, "--json"}, &out, &errBuf); code == 0 {
		t.Fatalf("expected unapproved high-risk PR to fail verify")
	}

	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"--repo", root, "verify", "--tests-only", "--warn-only", "--ci-event-file", unapproved, "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("expected --warn-only to exit 0, got %d (%s)", code, errBuf.String())
	}

	approved := filepath.Join(root, "pr_approved.json")
	_ = os.WriteFile(approved, []byte(`{"pull_request": {"number": 12, "labels": [{"name": "grc-human-approved"}]}}`), 0o644)

	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"--repo", root, "verify", "--tests-only", "--ci-event-file", approved}, &out, &errBuf); code != 0 {
		t.Fatalf("expected approved PR to pass verify, got %d (%s / %s)", code, out.String(), errBuf.String())
	}
}

func TestPhase2MCPAndPRIntentGateEndToEnd(t *testing.T) {
	root := t.TempDir()
	initGitRepo(t, root)

	var out, errBuf bytes.Buffer
	if code := runCLI([]string{"--repo", root, "init", "--pack", "iso27001"}, &out, &errBuf); code != 0 {
		t.Fatalf("init failed: %s", errBuf.String())
	}
	commitAll(t, root, "baseline")

	_ = os.MkdirAll(filepath.Join(root, "internal/demo"), 0o755)
	_ = os.WriteFile(filepath.Join(root, "internal/demo/math.go"), []byte("package demo\nfunc Add(a, b int) int { return a + b }\n"), 0o644)

	// 1. Test MCP server stream handling
	srv := mcp.NewServer(root)
	var mcpOut bytes.Buffer
	req := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"check_plan_risk","arguments":{"file_paths":["internal/demo/math.go"]}}}` + "\n"
	if err := srv.ServeStreams(strings.NewReader(req), &mcpOut); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(mcpOut.String(), "ISO27001-A.8.28") {
		t.Fatalf("expected ISO27001-A.8.28 in MCP plan output: %s", mcpOut.String())
	}

	// 2. Generate Reviewer Guide & test --intent-only gate
	guidePath := filepath.Join(root, "guide.md")
	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"--repo", root, "guide", "-o", guidePath}, &out, &errBuf); code != 0 {
		t.Fatalf("guide failed: %s", errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"--repo", root, "verify", "--intent-only", "--intent-file", guidePath}, &out, &errBuf); code == 0 {
		t.Fatalf("expected unfilled TODO guide to fail --intent-only")
	}

	rawGuide, _ := os.ReadFile(guidePath)
	filled := strings.Replace(
		string(rawGuide),
		"TODO: summarize key inputs, trust boundaries, invariants checked, and outputs",
		"fn Add(a, b): return a + b",
		1,
	)
	_ = os.WriteFile(guidePath, []byte(filled), 0o644)

	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"--repo", root, "verify", "--intent-only", "--intent-file", guidePath}, &out, &errBuf); code != 0 {
		t.Fatalf("expected filled guide to pass --intent-only: %s / %s", out.String(), errBuf.String())
	}
}

func TestPhase3KeygenReviewAndSignedOSCALAttestEndToEnd(t *testing.T) {
	root := t.TempDir()
	initGitRepo(t, root)

	var out, errBuf bytes.Buffer
	if code := runCLI([]string{"--repo", root, "init", "--pack", "iso27001,iso42001,soc2"}, &out, &errBuf); code != 0 {
		t.Fatalf("init failed: %s", errBuf.String())
	}
	commitAll(t, root, "baseline")

	_ = os.MkdirAll(filepath.Join(root, "internal/svc"), 0o755)
	_ = os.WriteFile(filepath.Join(root, "internal/svc/handler.go"), []byte("package svc\nfunc Ping() string { return \"pong\" }\n"), 0o644)

	// 1. Generate Ed25519 keypair outside the repo
	keyDir := t.TempDir()
	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"keygen", "--out-dir", keyDir, "--prefix", "testkey"}, &out, &errBuf); code != 0 {
		t.Fatalf("keygen failed: %s", errBuf.String())
	}
	privPath := filepath.Join(keyDir, "testkey.key")
	pubPath := filepath.Join(keyDir, "testkey.pub")

	// 2. Spin up local OpenAI-compatible mock endpoint for 3-pass `grc-gate review`
	mockLLM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{
				{
					"message": map[string]string{
						"content": `{"passed":true,"discrepancy_detected":false,"summary":"Compliant across rubric.","findings":[]}`,
					},
				},
			},
		})
	}))
	defer mockLLM.Close()

	reviewJSONPath := filepath.Join(keyDir, "review.json")
	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{
		"--repo", root,
		"review",
		"--provider", "openai",
		"--model", "local-mlx-model",
		"--endpoint", mockLLM.URL,
		"-o", reviewJSONPath,
	}, &out, &errBuf); code != 0 {
		t.Fatalf("review failed (code=%d): %s / %s", code, out.String(), errBuf.String())
	}

	// 3. Create signed NIST OSCAL 1.1.2 attestation bundle & verify signature offline!
	oscalPath := filepath.Join(root, ".grc/evidence/release.oscal.json")
	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{
		"--repo", root,
		"attest",
		"--format", "oscal",
		"--key", privPath,
		"--review-file", reviewJSONPath,
		"--approver", "peter@onereddog.com.au",
		"--tests-only",
		"-o", oscalPath,
	}, &out, &errBuf); code != 0 {
		t.Fatalf("attest oscal failed (code=%d): %s / %s", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{
		"--repo", root,
		"attest",
		"--verify-bundle", oscalPath,
		"--pub", pubPath,
		"--require-signed",
	}, &out, &errBuf); code != 0 {
		t.Fatalf("attest --verify-bundle failed (code=%d): %s / %s", code, out.String(), errBuf.String())
	}
}

func TestPhase4ObserveDriftTripKillswitchAndResetEndToEnd(t *testing.T) {
	root := t.TempDir()
	initGitRepo(t, root)

	var out, errBuf bytes.Buffer
	if code := runCLI([]string{"--repo", root, "init", "--pack", "iso27001"}, &out, &errBuf); code != 0 {
		t.Fatalf("init failed: %s", errBuf.String())
	}
	_ = os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example.com/svc\n\ngo 1.24\n"), 0o644)
	commitAll(t, root, "baseline")

	// 1. Save baseline & confirm clean observe
	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"--repo", root, "observe", "--save-baseline"}, &out, &errBuf); code != 0 {
		t.Fatalf("observe --save-baseline failed: %s", errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"--repo", root, "observe"}, &out, &errBuf); code != 0 {
		t.Fatalf("expected clean observe to exit 0: %s / %s", out.String(), errBuf.String())
	}

	// 2. Simulate Terraform IaC drift report modifying an IAM role -> trips killswitch!
	tfPlan := filepath.Join(root, "tfplan.json")
	_ = os.WriteFile(tfPlan, []byte(`{
	  "resource_changes": [
	    {"address": "aws_iam_role.agent_exec", "change": {"actions": ["update"]}}
	  ]
	}`), 0o644)

	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"--repo", root, "observe", "--iac", tfPlan}, &out, &errBuf); code == 0 {
		t.Fatalf("expected IaC drift to exit non-zero and trip killswitch")
	}
	if !strings.Contains(out.String(), "TRIPPED") {
		t.Fatalf("expected TRIPPED status in observe output: %s", out.String())
	}

	// 3. Low-risk file change is now automatically escalated to HIGH / human_gate!
	_ = os.MkdirAll(filepath.Join(root, "src"), 0o755)
	_ = os.WriteFile(filepath.Join(root, "src/hello.go"), []byte("package src\n"), 0o644)
	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"--repo", root, "plan", "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("plan failed: %s", errBuf.String())
	}
	if !strings.Contains(out.String(), `"routing": "human_gate"`) {
		t.Fatalf("expected tripped killswitch to force human_gate routing, got: %s", out.String())
	}

	// 4. Reset without --reason must fail; reset with --reason restores active state!
	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"--repo", root, "reset"}, &out, &errBuf); code == 0 {
		t.Fatalf("expected reset without --reason to fail")
	}

	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"--repo", root, "reset", "--reason", "Reverted drifted IAM policy in AWS"}, &out, &errBuf); code != 0 {
		t.Fatalf("expected reset with --reason to succeed: %s", errBuf.String())
	}
}

func TestNistStandaloneAndFullAllPacksIntegrity(t *testing.T) {
	// 1. Standalone `--pack nist` must filter obligations cleanly and pass doctor
	nistRoot := t.TempDir()
	initGitRepo(t, nistRoot)
	var out, errBuf bytes.Buffer
	if code := runCLI([]string{"--repo", nistRoot, "init", "--pack", "nist"}, &out, &errBuf); code != 0 {
		t.Fatalf("init --pack nist failed: %s", errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"--repo", nistRoot, "doctor", "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("doctor --pack nist failed: %s", errBuf.String())
	}

	// 2. Full default 4-pack init (`iso27001,iso42001,soc2,nist` = 74 controls, 11 obligations)
	allRoot := t.TempDir()
	initGitRepo(t, allRoot)
	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"--repo", allRoot, "init"}, &out, &errBuf); code != 0 {
		t.Fatalf("full init failed: %s", errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"--repo", allRoot, "doctor", "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("full doctor failed: %s", errBuf.String())
	}
	var doc map[string]any
	_ = json.Unmarshal(out.Bytes(), &doc)
	if int(doc["controls_count"].(float64)) != 74 || int(doc["obligations_count"].(float64)) != 11 {
		t.Fatalf("expected 74 controls and 11 obligations, got %+v", doc)
	}
}
