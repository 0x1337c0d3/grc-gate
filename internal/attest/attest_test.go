package attest

import (
	"bytes"
	"strings"
	"testing"

	"github.com/0x1337c0d3/grc-gate/internal/core"
)

func samplePayload() AttestationPayload {
	return AttestationPayload{
		AttestationID: "550e8400-e29b-41d4-a716-446655440000",
		GeneratedAt:   "2026-12-01T01:30:00Z",
		CommitSHA:     "6b4bc4a1234567890abcdef",
		OverallPassed: true,
		RiskTier:      core.RiskHigh,
		Routing:       core.RoutingHumanGate,
		ProductIntent: "Zero-trust AI-SDLC gatekeeper",
		Approvals: []ApprovalRecord{
			{
				Actor:     "peter@onereddog.com.au",
				Role:      "human",
				Mechanism: "grc-human-approved",
				Timestamp: "2026-12-01T01:30:00Z",
			},
		},
		Plan: &core.ChangePlan{
			RiskTier: core.RiskHigh,
			Routing:  core.RoutingHumanGate,
			TriggeredControls: []core.TriggeredControlSummary{
				{
					ID:              "ISO27001-A.8.28",
					Framework:       "ISO/IEC 27001:2022",
					Title:           "Secure Coding",
					DefaultRiskTier: core.RiskLow,
				},
				{
					ID:              "ISO42001-A.9.3",
					Framework:       "ISO/IEC 42001:2023",
					Title:           "Human Oversight of AI Systems",
					DefaultRiskTier: core.RiskHigh,
				},
			},
		},
	}
}

func TestSignsAndVerifiesJSONAndOSCALBundlesAndDetectsTampering(t *testing.T) {
	privB64, pubB64, err := GenerateEd25519Keypair()
	if err != nil {
		t.Fatal(err)
	}
	priv, err := ParsePrivateKey(privB64)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ParsePublicKey(pubB64)
	if err != nil {
		t.Fatal(err)
	}

	for _, format := range []Format{FormatJSON, FormatOSCAL} {
		bundleBytes, sigEnv, err := BuildBundle(samplePayload(), format, priv)
		if err != nil {
			t.Fatalf("BuildBundle(%s) failed: %v", format, err)
		}
		if !sigEnv.Signed || sigEnv.Algorithm != "ed25519-sha256" {
			t.Fatalf("expected signed ed25519-sha256 envelope, got %+v", sigEnv)
		}
		if format == FormatOSCAL && !strings.Contains(string(bundleBytes), `"oscal-version": "1.1.2"`) {
			t.Fatalf("expected OSCAL 1.1.2 output, got:\n%s", string(bundleBytes))
		}

		res, err := VerifyBundle(bundleBytes, pub, true)
		if err != nil || !res.Valid || !res.Signed {
			t.Fatalf("expected valid signature for %s, got %+v (err=%v)", format, res, err)
		}

		// Tamper with a single control ID inside the signed artifact -> must fail verification!
		tampered := bytes.Replace(bundleBytes, []byte("ISO27001-A.8.28"), []byte("ISO27001-A.8.99"), 1)
		badRes, err := VerifyBundle(tampered, pub, true)
		if err != nil {
			t.Fatal(err)
		}
		if badRes.Valid {
			t.Fatalf("expected tampered %s bundle to fail cryptographic verification!", format)
		}

		// Wrong public key -> must fail verification!
		_, wrongPubB64, _ := GenerateEd25519Keypair()
		wrongPub, _ := ParsePublicKey(wrongPubB64)
		wrongRes, err := VerifyBundle(bundleBytes, wrongPub, true)
		if err != nil || wrongRes.Valid {
			t.Fatalf("expected wrong public key to fail verification for %s", format)
		}
	}
}

func TestVerifyBundlePreservesForwardCompatibilityWithUnknownFields(t *testing.T) {
	privB64, pubB64, err := GenerateEd25519Keypair()
	if err != nil {
		t.Fatal(err)
	}
	priv, err := ParsePrivateKey(privB64)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ParsePublicKey(pubB64)
	if err != nil {
		t.Fatal(err)
	}

	// Simulate a bundle signed by a different version containing an extra future field in payload.
	rawPayload := []byte(`{"schema_version":"1.0","attestation_id":"abc","generated_at":"2026-12-01T00:00:00Z","commit_sha":"deadbeef","overall_passed":true,"risk_tier":"low","routing":"agent_merge","product_intent":"test","approvals":[],"scanner_results":[],"future_field":"v2-metadata"}`)
	sigEnv := computeSignatureEnvelope(rawPayload, priv)

	// Re-format with indentation like a saved file
	var doc bytes.Buffer
	doc.WriteString("{\n  \"payload\": ")
	doc.Write(rawPayload)
	doc.WriteString(",\n  \"signature\": {\n")
	doc.WriteString(`    "signed": true, "algorithm": "` + sigEnv.Algorithm + `", "payload_sha256": "` + sigEnv.PayloadSHA256 + `", "public_key": "` + sigEnv.PublicKey + `", "signature": "` + sigEnv.Signature + `"`)
	doc.WriteString("\n  }\n}\n")

	res, err := VerifyBundle(doc.Bytes(), pub, true)
	if err != nil || !res.Valid || !res.Signed {
		t.Fatalf("expected forward-compatible verification to succeed, got %+v (err=%v)", res, err)
	}
}
