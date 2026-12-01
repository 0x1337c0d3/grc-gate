package scanners

import "testing"

func TestParseScannerSpecs(t *testing.T) {
	s1, err := ParseSpec("gitleaks")
	if err != nil || s1.Kind != KindGitleaks {
		t.Fatalf("unexpected gitleaks parse: %+v, err=%v", s1, err)
	}

	s2, err := ParseSpec("semgrep:.grc/policies/go-security.yaml")
	if err != nil || s2.Kind != KindSemgrep || s2.Config != ".grc/policies/go-security.yaml" {
		t.Fatalf("unexpected semgrep parse: %+v, err=%v", s2, err)
	}

	s3, err := ParseSpec("govulncheck")
	if err != nil || s3.Kind != KindGovulncheck {
		t.Fatalf("unexpected govulncheck parse: %+v, err=%v", s3, err)
	}

	s4, err := ParseSpec("custom:vet:go vet ./...")
	if err != nil || s4.Kind != KindCustom || s4.Name != "vet" || s4.Command != "go vet ./..." {
		t.Fatalf("unexpected custom parse: %+v, err=%v", s4, err)
	}
}

func TestParseSARIF210Findings(t *testing.T) {
	sarif := `{
	  "version": "2.1.0",
	  "runs": [{
	    "results": [{
	      "ruleId": "hardcoded-api-key",
	      "level": "error",
	      "message": { "text": "Detected hardcoded token" },
	      "locations": [{
	        "physicalLocation": {
	          "artifactLocation": { "uri": "internal/auth/client.go" },
	          "region": { "startLine": 42 }
	        }
	      }]
	    }]
	  }]
	}`
	findings, err := ParseSARIFBytes([]byte(sarif), "semgrep")
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || findings[0].RuleID != "hardcoded-api-key" || findings[0].Line != 42 {
		t.Fatalf("unexpected findings: %+v", findings)
	}
}
