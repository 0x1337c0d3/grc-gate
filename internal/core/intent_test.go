package core

import (
	"strings"
	"testing"
)

func TestGeneratedTemplateRejectsTodoThenPassesWhenFilled(t *testing.T) {
	root := t.TempDir()
	writeFixtureRepo(t, root, "active")
	g, err := LoadGraph(root)
	if err != nil {
		t.Fatal(err)
	}

	plan := EvaluateFiles(g, "", []string{"src/auth/jwt.go"})
	tmpl := GenerateReviewerGuideTemplate(g, plan)

	rawReport := ValidateReviewerGuide(".grc/pr-guide.md", tmpl, plan)
	if rawReport.Passed {
		t.Fatalf("expected unfilled TODO template to fail validation")
	}

	completed := strings.Replace(
		tmpl,
		"TODO: summarize key inputs, trust boundaries, invariants checked, and outputs",
		"fn verifyJWT(token): validateSignature(token) && enforceExpiry(token)",
		1,
	)
	okReport := ValidateReviewerGuide(".grc/pr-guide.md", completed, plan)
	if !okReport.Passed {
		t.Fatalf("expected completed template to pass, violations: %+v", okReport.Violations)
	}
}

func TestCatchesBrokenMermaidBracketsAndMissingTriggeredControls(t *testing.T) {
	root := t.TempDir()
	writeFixtureRepo(t, root, "active")
	g, err := LoadGraph(root)
	if err != nil {
		t.Fatal(err)
	}

	plan := EvaluateFiles(g, "", []string{"src/auth/jwt.go"})
	bad := `# PR Guide

` + "```mermaid" + `
flowchart LR
    A["Unclosed bracket --> B["Vault"]
` + "```" + `

` + "```pseudocode" + `
validate_token(req)
` + "```" + `

| Tier | ID | Framework | Title | Risk |
| :--- | :--- | :--- | :--- | :--- |
| Obligation | OBL-GDPR-32 | GDPR | Security | high |
`
	rep := ValidateReviewerGuide("PR#42", bad, plan)
	if rep.Passed {
		t.Fatalf("expected broken mermaid and missing ISO27001-A.8.5 to fail")
	}
	if len(rep.Violations) < 2 {
		t.Fatalf("expected both mermaid and missing control violations, got %+v", rep.Violations)
	}
}
