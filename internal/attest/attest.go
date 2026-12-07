// Package attest implements cryptographic signing (Ed25519 + SHA-256) and
// compliance evidence bundling in both canonical JSON and NIST OSCAL 1.1.2
// `assessment-results` formats.
package attest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/0x1337c0d3/grc-gate/internal/core"
	"github.com/0x1337c0d3/grc-gate/internal/reviewer"
	"github.com/0x1337c0d3/grc-gate/internal/scanners"
)

type Format string

const (
	FormatJSON  Format = "json"
	FormatOSCAL Format = "oscal"
)

type ApprovalRecord struct {
	Actor     string `json:"actor"`
	Role      string `json:"role"` // "human" | "agent" | "ci"
	Mechanism string `json:"mechanism"`
	Timestamp string `json:"timestamp"`
}

type AttestationPayload struct {
	SchemaVersion    string                           `json:"schema_version"`
	AttestationID    string                           `json:"attestation_id"`
	GeneratedAt      string                           `json:"generated_at"`
	CommitSHA        string                           `json:"commit_sha"`
	BaseRef          string                           `json:"base_ref,omitempty"`
	OverallPassed    bool                             `json:"overall_passed"`
	RiskTier         core.RiskTier                    `json:"risk_tier"`
	Routing          core.RoutingDecision             `json:"routing"`
	ProductIntent    string                           `json:"product_intent"`
	Approvals        []ApprovalRecord                 `json:"approvals"`
	Plan             *core.ChangePlan                 `json:"plan"`
	TestLocks        *core.TestLockVerificationReport `json:"test_locks,omitempty"`
	IntentValidation *core.IntentValidationReport     `json:"intent_validation,omitempty"`
	ScannerResults   []scanners.ScannerRunResult      `json:"scanner_results"`
	LoopedReview     *reviewer.LoopedReviewReport     `json:"looped_review,omitempty"`
}

type SignatureEnvelope struct {
	Signed        bool   `json:"signed"`
	Algorithm     string `json:"algorithm"`
	PayloadSHA256 string `json:"payload_sha256"`
	PublicKey     string `json:"public_key,omitempty"`
	Signature     string `json:"signature,omitempty"`
}

type SignedBundle struct {
	Payload   AttestationPayload `json:"payload"`
	Signature SignatureEnvelope  `json:"signature"`
}

type VerificationResult struct {
	Format        Format `json:"format"`
	Valid         bool   `json:"valid"`
	Signed        bool   `json:"signed"`
	CommitSHA     string `json:"commit_sha"`
	PayloadSHA256 string `json:"payload_sha256"`
	PublicKey     string `json:"public_key,omitempty"`
	Reason        string `json:"reason,omitempty"`
}

// GenerateEd25519Keypair generates a base64-encoded Ed25519 private and public keypair.
func GenerateEd25519Keypair() (privB64 string, pubB64 string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(priv), base64.StdEncoding.EncodeToString(pub), nil
}

// ParsePrivateKey decodes a base64 or hex Ed25519 private key (either 64-byte full key or 32-byte seed).
func ParsePrivateKey(raw string) (ed25519.PrivateKey, error) {
	trimmed := strings.TrimSpace(raw)
	for _, line := range strings.Split(trimmed, "\n") {
		l := strings.TrimSpace(line)
		if l != "" && !strings.HasPrefix(l, "---") && !strings.HasPrefix(l, "#") {
			trimmed = l
			break
		}
	}

	var decoded []byte
	if b, err := base64.StdEncoding.DecodeString(trimmed); err == nil && (len(b) == ed25519.PrivateKeySize || len(b) == ed25519.SeedSize) {
		decoded = b
	} else if b, err := hex.DecodeString(trimmed); err == nil && (len(b) == ed25519.PrivateKeySize || len(b) == ed25519.SeedSize) {
		decoded = b
	} else {
		return nil, fmt.Errorf("invalid Ed25519 private key encoding (expected base64 or hex 32-byte seed or 64-byte key)")
	}

	if len(decoded) == ed25519.SeedSize {
		return ed25519.NewKeyFromSeed(decoded), nil
	}
	return ed25519.PrivateKey(decoded), nil
}

func ParsePublicKey(raw string) (ed25519.PublicKey, error) {
	trimmed := strings.TrimSpace(raw)
	for _, line := range strings.Split(trimmed, "\n") {
		l := strings.TrimSpace(line)
		if l != "" && !strings.HasPrefix(l, "---") && !strings.HasPrefix(l, "#") {
			trimmed = l
			break
		}
	}
	if b, err := base64.StdEncoding.DecodeString(trimmed); err == nil && len(b) == ed25519.PublicKeySize {
		return ed25519.PublicKey(b), nil
	}
	if b, err := hex.DecodeString(trimmed); err == nil && len(b) == ed25519.PublicKeySize {
		return ed25519.PublicKey(b), nil
	}
	return nil, fmt.Errorf("invalid Ed25519 public key encoding (expected 32-byte base64 or hex key)")
}

func LoadPrivateKeyFromFileOrEnv(keyPath string) (ed25519.PrivateKey, error) {
	if keyPath != "" {
		b, err := os.ReadFile(keyPath)
		if err != nil {
			return nil, err
		}
		return ParsePrivateKey(string(b))
	}
	if envKey := strings.TrimSpace(os.Getenv("GRC_SIGNING_PRIVATE_KEY")); envKey != "" {
		return ParsePrivateKey(envKey)
	}
	return nil, nil
}

// BuildBundle serializes `payload` in either JSON or NIST OSCAL 1.1.2 format and signs it with `privKey` (when non-nil).
func BuildBundle(payload AttestationPayload, format Format, privKey ed25519.PrivateKey) ([]byte, *SignatureEnvelope, error) {
	if payload.SchemaVersion == "" {
		payload.SchemaVersion = "1.0"
	}
	if payload.AttestationID == "" {
		payload.AttestationID = newUUIDv4()
	}
	if payload.GeneratedAt == "" {
		payload.GeneratedAt = time.Now().UTC().Format(time.RFC3339)
	}
	if payload.Approvals == nil {
		payload.Approvals = []ApprovalRecord{}
	}
	if payload.ScannerResults == nil {
		payload.ScannerResults = []scanners.ScannerRunResult{}
	}

	switch format {
	case FormatJSON, "":
		canonicalPayload, err := json.Marshal(payload)
		if err != nil {
			return nil, nil, err
		}
		sigEnv := computeSignatureEnvelope(canonicalPayload, privKey)
		bundle := SignedBundle{
			Payload:   payload,
			Signature: sigEnv,
		}
		out, err := json.MarshalIndent(bundle, "", "  ")
		if err != nil {
			return nil, nil, err
		}
		out = append(out, '\n')
		return out, &sigEnv, nil

	case FormatOSCAL:
		oscalCore := buildOSCALCore(payload)
		canonicalCore, err := json.Marshal(oscalCore)
		if err != nil {
			return nil, nil, err
		}
		sigEnv := computeSignatureEnvelope(canonicalCore, privKey)
		envelope := oscalSignedDocument{
			AssessmentResults: oscalCore,
			GrcSignature:      sigEnv,
		}
		out, err := json.MarshalIndent(envelope, "", "  ")
		if err != nil {
			return nil, nil, err
		}
		out = append(out, '\n')
		return out, &sigEnv, nil

	default:
		return nil, nil, fmt.Errorf("unsupported attestation format '%s' (expected 'json' or 'oscal')", format)
	}
}

// VerifyBundle verifies SHA-256 integrity and Ed25519 cryptographic authenticity of a JSON or OSCAL bundle.
// It compacts the raw JSON payload directly rather than re-marshaling through Go structs so that
// historical audit bundles remain verifiable even when future schema fields are added.
func VerifyBundle(bundleBytes []byte, expectedPubKey ed25519.PublicKey, requireSigned bool) (*VerificationResult, error) {
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(bundleBytes, &probe); err != nil {
		return nil, fmt.Errorf("invalid attestation JSON: %w", err)
	}

	if rawOSCAL, isOSCAL := probe["assessment-results"]; isOSCAL {
		var doc oscalSignedDocument
		if err := json.Unmarshal(bundleBytes, &doc); err != nil {
			return nil, fmt.Errorf("invalid OSCAL attestation document: %w", err)
		}
		var compact bytes.Buffer
		if err := json.Compact(&compact, rawOSCAL); err != nil {
			return nil, fmt.Errorf("failed to compact OSCAL assessment-results: %w", err)
		}
		commitSHA := ""
		for _, p := range doc.AssessmentResults.Metadata.Props {
			if p.Name == "commit-sha" {
				commitSHA = p.Value
			}
		}
		return verifyEnvelope(FormatOSCAL, commitSHA, compact.Bytes(), doc.GrcSignature, expectedPubKey, requireSigned), nil
	}

	rawPayload, hasPayload := probe["payload"]
	if !hasPayload {
		return nil, fmt.Errorf("invalid JSON attestation bundle: missing 'payload' field")
	}
	var bundle SignedBundle
	if err := json.Unmarshal(bundleBytes, &bundle); err != nil {
		return nil, fmt.Errorf("invalid JSON attestation bundle: %w", err)
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, rawPayload); err != nil {
		return nil, fmt.Errorf("failed to compact attestation payload: %w", err)
	}
	return verifyEnvelope(FormatJSON, bundle.Payload.CommitSHA, compact.Bytes(), bundle.Signature, expectedPubKey, requireSigned), nil
}

func computeSignatureEnvelope(canonical []byte, privKey ed25519.PrivateKey) SignatureEnvelope {
	sum := sha256.Sum256(canonical)
	digestHex := hex.EncodeToString(sum[:])

	if len(privKey) == ed25519.PrivateKeySize {
		sig := ed25519.Sign(privKey, canonical)
		pub := privKey.Public().(ed25519.PublicKey)
		return SignatureEnvelope{
			Signed:        true,
			Algorithm:     "ed25519-sha256",
			PayloadSHA256: digestHex,
			PublicKey:     base64.StdEncoding.EncodeToString(pub),
			Signature:     base64.StdEncoding.EncodeToString(sig),
		}
	}

	return SignatureEnvelope{
		Signed:        false,
		Algorithm:     "sha256-unsigned",
		PayloadSHA256: digestHex,
	}
}

func verifyEnvelope(
	format Format,
	commitSHA string,
	canonical []byte,
	sigEnv SignatureEnvelope,
	expectedPub ed25519.PublicKey,
	requireSigned bool,
) *VerificationResult {
	sum := sha256.Sum256(canonical)
	actualHex := hex.EncodeToString(sum[:])

	if sigEnv.PayloadSHA256 != actualHex {
		return &VerificationResult{
			Format:        format,
			Valid:         false,
			Signed:        sigEnv.Signed,
			CommitSHA:     commitSHA,
			PayloadSHA256: actualHex,
			PublicKey:     sigEnv.PublicKey,
			Reason:        fmt.Sprintf("payload SHA-256 mismatch (recorded %s, computed %s — bundle was tampered)", sigEnv.PayloadSHA256, actualHex),
		}
	}

	if !sigEnv.Signed {
		if requireSigned || len(expectedPub) > 0 {
			return &VerificationResult{
				Format:        format,
				Valid:         false,
				Signed:        false,
				CommitSHA:     commitSHA,
				PayloadSHA256: actualHex,
				Reason:        "bundle is unsigned, but cryptographic signature verification was required",
			}
		}
		return &VerificationResult{
			Format:        format,
			Valid:         true,
			Signed:        false,
			CommitSHA:     commitSHA,
			PayloadSHA256: actualHex,
		}
	}

	embeddedPub, err := ParsePublicKey(sigEnv.PublicKey)
	if err != nil {
		return &VerificationResult{
			Format:        format,
			Valid:         false,
			Signed:        true,
			CommitSHA:     commitSHA,
			PayloadSHA256: actualHex,
			Reason:        "invalid embedded public key: " + err.Error(),
		}
	}

	if len(expectedPub) > 0 && !embeddedPub.Equal(expectedPub) {
		return &VerificationResult{
			Format:        format,
			Valid:         false,
			Signed:        true,
			CommitSHA:     commitSHA,
			PayloadSHA256: actualHex,
			PublicKey:     sigEnv.PublicKey,
			Reason:        "embedded public key does not match expected verifier public key",
		}
	}

	sigBytes, err := base64.StdEncoding.DecodeString(sigEnv.Signature)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return &VerificationResult{
			Format:        format,
			Valid:         false,
			Signed:        true,
			CommitSHA:     commitSHA,
			PayloadSHA256: actualHex,
			PublicKey:     sigEnv.PublicKey,
			Reason:        "invalid Ed25519 signature encoding",
		}
	}

	if !ed25519.Verify(embeddedPub, canonical, sigBytes) {
		return &VerificationResult{
			Format:        format,
			Valid:         false,
			Signed:        true,
			CommitSHA:     commitSHA,
			PayloadSHA256: actualHex,
			PublicKey:     sigEnv.PublicKey,
			Reason:        "Ed25519 cryptographic signature verification failed",
		}
	}

	return &VerificationResult{
		Format:        format,
		Valid:         true,
		Signed:        true,
		CommitSHA:     commitSHA,
		PayloadSHA256: actualHex,
		PublicKey:     sigEnv.PublicKey,
	}
}

// ---------------------------------------------------------------------------
// NIST OSCAL 1.1.2 `assessment-results` Compilation
// ---------------------------------------------------------------------------

type oscalSignedDocument struct {
	AssessmentResults oscalAssessmentResults `json:"assessment-results"`
	GrcSignature      SignatureEnvelope      `json:"x-grc-signature"`
}

type oscalProp struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type oscalMetadata struct {
	Title        string      `json:"title"`
	LastModified string      `json:"last-modified"`
	Version      string      `json:"version"`
	OscalVersion string      `json:"oscal-version"`
	Props        []oscalProp `json:"props"`
}

type oscalImportAP struct {
	Href string `json:"href"`
}

type oscalObservation struct {
	UUID        string      `json:"uuid"`
	Title       string      `json:"title"`
	Description string      `json:"description"`
	Methods     []string    `json:"methods"`
	Collected   string      `json:"collected"`
	Props       []oscalProp `json:"props,omitempty"`
}

type oscalTargetStatus struct {
	State string `json:"state"` // "satisfied" | "not-satisfied"
}

type oscalTarget struct {
	Type     string            `json:"type"`
	TargetID string            `json:"target-id"`
	Status   oscalTargetStatus `json:"status"`
}

type oscalFinding struct {
	UUID        string      `json:"uuid"`
	Title       string      `json:"title"`
	Description string      `json:"description"`
	Target      oscalTarget `json:"target"`
}

type oscalResultEntry struct {
	UUID         string             `json:"uuid"`
	Title        string             `json:"title"`
	Description  string             `json:"description"`
	Start        string             `json:"start"`
	End          string             `json:"end"`
	Observations []oscalObservation `json:"observations"`
	Findings     []oscalFinding     `json:"findings"`
}

type oscalAssessmentResults struct {
	UUID     string             `json:"uuid"`
	Metadata oscalMetadata      `json:"metadata"`
	ImportAP oscalImportAP      `json:"import-ap"`
	Results  []oscalResultEntry `json:"results"`
}

func buildOSCALCore(p AttestationPayload) oscalAssessmentResults {
	var observations []oscalObservation

	if p.TestLocks != nil {
		observations = append(observations, oscalObservation{
			UUID:        deterministicUUID(p.AttestationID, "obs:test-locks"),
			Title:       "SHA-256 Test Immutability Lock Verification",
			Description: fmt.Sprintf("Verified %d immutable compliance test(s); passed=%v, override=%v", p.TestLocks.VerifiedCount, p.TestLocks.Passed, p.TestLocks.OverrideUsed),
			Methods:     []string{"TEST", "EXAMINE"},
			Collected:   p.GeneratedAt,
		})
	}

	if p.IntentValidation != nil {
		observations = append(observations, oscalObservation{
			UUID:        deterministicUUID(p.AttestationID, "obs:intent"),
			Title:       "PR Reviewer Guide & Mermaid Intent Validation",
			Description: fmt.Sprintf("Source '%s': passed=%v, mermaid_blocks=%d, pseudocode=%v", p.IntentValidation.SourceLabel, p.IntentValidation.Passed, p.IntentValidation.MermaidBlocksFound, p.IntentValidation.PseudocodeFound),
			Methods:     []string{"EXAMINE"},
			Collected:   p.GeneratedAt,
		})
	}

	for _, s := range p.ScannerResults {
		observations = append(observations, oscalObservation{
			UUID:        deterministicUUID(p.AttestationID, "obs:scanner:"+s.Label),
			Title:       "Automated Security Scanner: " + s.Label,
			Description: fmt.Sprintf("Scanner '%s' completed in %dms: passed=%v, findings=%d", s.Label, s.DurationMs, s.Passed, len(s.Findings)),
			Methods:     []string{"TEST"},
			Collected:   p.GeneratedAt,
		})
	}

	if p.LoopedReview != nil {
		for _, pass := range p.LoopedReview.Passes {
			observations = append(observations, oscalObservation{
				UUID:        deterministicUUID(p.AttestationID, "obs:review:"+string(pass.Pass)),
				Title:       pass.Title,
				Description: fmt.Sprintf("[%s/%s] passed=%v, discrepancy=%v: %s", pass.Provider, pass.Model, pass.Passed, pass.DiscrepancyDetected, pass.Summary),
				Methods:     []string{"EXAMINE"},
				Collected:   p.GeneratedAt,
			})
		}
	}
	if observations == nil {
		observations = []oscalObservation{}
	}

	state := "not-satisfied"
	if p.OverallPassed {
		state = "satisfied"
	}

	var findings []oscalFinding
	if p.Plan != nil {
		for _, ctl := range p.Plan.TriggeredControls {
			findings = append(findings, oscalFinding{
				UUID:        deterministicUUID(p.AttestationID, "finding:"+ctl.ID),
				Title:       fmt.Sprintf("%s — %s", ctl.ID, ctl.Title),
				Description: fmt.Sprintf("Continuous Compliance-as-Code verification for %s (%s) at commit %s.", ctl.ID, ctl.Framework, p.CommitSHA),
				Target: oscalTarget{
					Type:     "objective-id",
					TargetID: ctl.ID,
					Status:   oscalTargetStatus{State: state},
				},
			})
		}
	}
	if findings == nil {
		findings = []oscalFinding{}
	}

	return oscalAssessmentResults{
		UUID: p.AttestationID,
		Metadata: oscalMetadata{
			Title:        "grc-gate Continuous Compliance-as-Code Assessment Results",
			LastModified: p.GeneratedAt,
			Version:      p.SchemaVersion,
			OscalVersion: "1.1.2",
			Props: []oscalProp{
				{Name: "commit-sha", Value: p.CommitSHA},
				{Name: "risk-tier", Value: string(p.RiskTier)},
				{Name: "routing", Value: string(p.Routing)},
				{Name: "overall-passed", Value: fmt.Sprintf("%v", p.OverallPassed)},
			},
		},
		ImportAP: oscalImportAP{Href: ".grc/vision.yaml"},
		Results: []oscalResultEntry{
			{
				UUID:         deterministicUUID(p.AttestationID, "result:primary"),
				Title:        fmt.Sprintf("AI-SDLC Pre-Merge & Merge Attestation (%s)", shortSHA(p.CommitSHA)),
				Description:  p.ProductIntent,
				Start:        p.GeneratedAt,
				End:          p.GeneratedAt,
				Observations: observations,
				Findings:     findings,
			},
		},
	}
}

func newUUIDv4() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func deterministicUUID(seedA, seedB string) string {
	sum := sha256.Sum256([]byte(seedA + "|" + seedB))
	b := sum[:16]
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func shortSHA(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	if s == "" {
		return "working-tree"
	}
	return s
}
