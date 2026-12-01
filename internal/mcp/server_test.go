package mcp

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func makeMCPFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for _, sub := range []string{".grc/obligations", ".grc/controls", ".grc/applications"} {
		if err := os.MkdirAll(filepath.Join(root, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(root, ".grc/vision.yaml"), []byte(`version: 1
product_intent: "MCP Go test service"
default_risk_tier: low
invariants: ["Never leak tokens"]
`), 0o644)

	_ = os.WriteFile(filepath.Join(root, ".grc/controls/iso.yaml"), []byte(`version: 1
framework: "ISO 27001"
controls:
  - id: ISO27001-A.8.5
    title: "Secure Auth"
    objective: "Strong auth"
    default_risk_tier: high
`), 0o644)

	_ = os.WriteFile(filepath.Join(root, ".grc/obligations/gdpr.yaml"), []byte(`version: 1
obligations:
  - id: OBL-GDPR-32
    authority: "GDPR Art. 32"
    summary: "Security"
    risk_tier: high
    controls: ["ISO27001-A.8.5"]
`), 0o644)

	_ = os.WriteFile(filepath.Join(root, ".grc/applications/app.yaml"), []byte(`version: 1
application:
  id: svc
  name: "Service"
  components:
    - id: auth
      description: "Auth"
      paths: ["src/auth/**"]
      controls: ["ISO27001-A.8.5"]
      enforcement:
        immutable_tests: ["tests/auth_test.go"]
        scanners: ["gitleaks"]
`), 0o644)

	return root
}

func TestHandlesMCPInitializeResourcesAndToolsOverStreams(t *testing.T) {
	root := makeMCPFixture(t)
	srv := NewServer(root)

	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"0.1"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"resources/read","params":{"uri":"grc://vision"}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_invariants","arguments":{"file_paths":["src/auth/login.go"]}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"generate_reviewer_guide_template","arguments":{"file_paths":["src/auth/login.go"]}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"check_drift","arguments":{}}}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := srv.ServeStreams(strings.NewReader(input), &out); err != nil {
		t.Fatal(err)
	}

	rawLines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(rawLines) != 5 {
		t.Fatalf("expected 5 responses (notification skipped), got %d: %s", len(rawLines), out.String())
	}

	var r2, r3, r4 map[string]any
	_ = json.Unmarshal([]byte(rawLines[1]), &r2)
	_ = json.Unmarshal([]byte(rawLines[2]), &r3)
	_ = json.Unmarshal([]byte(rawLines[3]), &r4)

	if !strings.Contains(rawLines[1], "MCP Go test service") {
		t.Fatalf("expected vision content in r2, got %s", rawLines[1])
	}
	if !strings.Contains(rawLines[2], "OBL-GDPR-32") || !strings.Contains(rawLines[2], "tests/auth_test.go") {
		t.Fatalf("expected invariants in r3, got %s", rawLines[2])
	}
	if !strings.Contains(rawLines[3], "```mermaid") || !strings.Contains(rawLines[3], "ISO27001-A.8.5") {
		t.Fatalf("expected reviewer guide template in r4, got %s", rawLines[3])
	}
}
