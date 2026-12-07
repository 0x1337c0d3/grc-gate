package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/0x1337c0d3/grc-gate/internal/attest"
	"github.com/0x1337c0d3/grc-gate/internal/core"
	"github.com/0x1337c0d3/grc-gate/internal/reviewer"
	"github.com/0x1337c0d3/grc-gate/internal/scanners"
)

func cmdKeygen(args []string, stdout, stderr io.Writer) (int, error) {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	defaultDir := ""
	if home, err := os.UserHomeDir(); err == nil {
		defaultDir = filepath.Join(home, ".config", "grc-gate")
	} else {
		defaultDir = "."
	}
	outDir := fs.String("out-dir", defaultDir, "Directory to write Ed25519 keypair files")
	prefix := fs.String("prefix", "grc-ed25519", "Filename prefix (<prefix>.key and <prefix>.pub)")
	force := fs.Bool("force", false, "Overwrite existing keypair files")
	if err := fs.Parse(args); err != nil {
		return 2, err
	}

	if err := os.MkdirAll(*outDir, 0o700); err != nil {
		return 2, err
	}
	privPath := filepath.Join(*outDir, *prefix+".key")
	pubPath := filepath.Join(*outDir, *prefix+".pub")

	if !*force {
		if _, err := os.Stat(privPath); err == nil {
			return 2, fmt.Errorf("private key already exists at '%s' (pass --force to overwrite)", privPath)
		}
	}

	privB64, pubB64, err := attest.GenerateEd25519Keypair()
	if err != nil {
		return 2, err
	}
	if err := os.WriteFile(privPath, []byte("# grc-gate Ed25519 private key (keep secret)\n"+privB64+"\n"), 0o600); err != nil {
		return 2, err
	}
	if err := os.WriteFile(pubPath, []byte("# grc-gate Ed25519 public key\n"+pubB64+"\n"), 0o644); err != nil {
		return 2, err
	}

	fmt.Fprintf(stdout, "Generated Ed25519 signing keypair:\n  Private key (0600): %s\n  Public key  (0644): %s\n", privPath, pubPath)
	return 0, nil
}

func cmdReview(repoRoot string, args []string, stdout, stderr io.Writer) (int, error) {
	fs := flag.NewFlagSet("review", flag.ContinueOnError)
	fs.SetOutput(stderr)
	provider := fs.String("provider", "auto", "LLM provider: auto, gemini, openai, anthropic, ollama")
	model := fs.String("model", "", "Override default model name for the selected provider")
	endpoint := fs.String("endpoint", "", "Custom base URL (e.g. Ollama/vLLM/MLX local server)")
	base := fs.String("base", "", "Git base ref to diff against")
	staged := fs.Bool("staged", false, "Inspect only staged index changes")
	intentFile := fs.String("intent-file", "", "Optional path to PR Reviewer Guide Markdown")
	ciEventFile := fs.String("ci-event-file", "", "Optional GitHub Actions event JSON payload path")
	output := fs.String("output", "", "Optional path to save review JSON transcript")
	outputShort := fs.String("o", "", "Optional path to save review JSON transcript (shorthand)")
	warnOnly := fs.Bool("warn-only", false, "Audit mode: report failures without non-zero exit code")
	jsonOut := fs.Bool("json", false, "Emit machine-readable JSON output")
	if err := fs.Parse(args); err != nil {
		return 2, err
	}

	outPath := *output
	if outPath == "" {
		outPath = *outputShort
	}

	g, err := core.LoadGraph(repoRoot)
	if err != nil {
		return 2, err
	}
	ciCtx, err := DetectCIContext(*ciEventFile)
	if err != nil {
		return 2, err
	}

	scope := core.DiffScope{Staged: *staged, Base: *base}
	plan, err := core.ComputePlan(repoRoot, g, scope)
	if err != nil {
		return 2, err
	}

	diff, err := reviewer.CollectGitDiff(repoRoot, scope)
	if err != nil {
		return 2, err
	}

	guideMD := readGuideMarkdownOptional(repoRoot, ciCtx, *intentFile)

	client, err := reviewer.NewHTTPClientFromEnv(reviewer.ClientConfig{
		Provider: reviewer.ProviderKind(strings.ToLower(strings.TrimSpace(*provider))),
		Model:    *model,
		Endpoint: *endpoint,
	})
	if err != nil {
		return 2, err
	}

	eng := reviewer.NewEngine(client)
	rep, err := eng.RunAllPasses(context.Background(), reviewer.ReviewInput{
		Vision:               g.Vision,
		Plan:                 plan,
		Diff:                 diff,
		ReviewerGuideContent: guideMD,
	})
	if err != nil {
		return 2, err
	}

	if outPath != "" {
		target := outPath
		if !filepath.IsAbs(target) {
			target = filepath.Join(repoRoot, target)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return 2, err
		}
		b, _ := json.MarshalIndent(rep, "", "  ")
		if err := os.WriteFile(target, append(b, '\n'), 0o644); err != nil {
			return 2, err
		}
	}

	if *jsonOut {
		b, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Fprintln(stdout, string(b))
	} else {
		printReviewHuman(stdout, rep)
	}

	if rep.Passed || *warnOnly {
		return 0, nil
	}
	return 1, nil
}

func cmdAttest(repoRoot string, args []string, stdout, stderr io.Writer) (int, error) {
	fs := flag.NewFlagSet("attest", flag.ContinueOnError)
	fs.SetOutput(stderr)
	verifyBundlePath := fs.String("verify-bundle", "", "Verify an existing JSON or OSCAL attestation bundle")
	pubPath := fs.String("pub", "", "Expected Ed25519 public key file when verifying a bundle")
	requireSigned := fs.Bool("require-signed", false, "Require cryptographic Ed25519 signature during --verify-bundle")

	formatStr := fs.String("format", "json", "Attestation output format: json or oscal")
	keyPath := fs.String("key", "", "Ed25519 private key file (or set GRC_SIGNING_PRIVATE_KEY)")
	allowUnsigned := fs.Bool("allow-unsigned", false, "Allow SHA-256 digest-only attestation when no Ed25519 signing key is provided")
	base := fs.String("base", "", "Git base ref to diff against")
	staged := fs.Bool("staged", false, "Inspect staged changes")
	testsOnly := fs.Bool("tests-only", false, "Skip subprocess security scanners when building attestation")
	allScanners := fs.Bool("all-scanners", false, "Run all declared scanners")
	intentFile := fs.String("intent-file", "", "Optional PR Reviewer Guide Markdown path to include")
	reviewFile := fs.String("review-file", "", "Optional JSON output from `grc-gate review -o ...` to embed")
	approver := fs.String("approver", "", "Optional human approver identifier to record")
	overrideReason := fs.String("override-reason", "", "Optional test-lock override justification")
	ciEventFile := fs.String("ci-event-file", "", "Optional GitHub Actions event JSON payload path")
	output := fs.String("output", "", "Explicit output path (defaults to .grc/evidence/<timestamp>-<sha>[.oscal].json)")
	outputShort := fs.String("o", "", "Explicit output path (shorthand)")
	jsonOut := fs.Bool("json", false, "Print verification/summary as JSON to stdout")
	if err := fs.Parse(args); err != nil {
		return 2, err
	}

	// Mode A: Offline Verification of an existing attestation bundle
	if *verifyBundlePath != "" {
		target := *verifyBundlePath
		if !filepath.IsAbs(target) {
			target = filepath.Join(repoRoot, target)
		}
		bundleBytes, err := os.ReadFile(target)
		if err != nil {
			return 2, err
		}
		var expectedPub ed25519.PublicKey
		if *pubPath != "" {
			pubRaw, err := os.ReadFile(*pubPath)
			if err != nil {
				return 2, err
			}
			expectedPub, err = attest.ParsePublicKey(string(pubRaw))
			if err != nil {
				return 2, err
			}
		}
		res, err := attest.VerifyBundle(bundleBytes, expectedPub, *requireSigned || len(expectedPub) > 0)
		if err != nil {
			return 2, err
		}
		if *jsonOut {
			b, _ := json.MarshalIndent(res, "", "  ")
			fmt.Fprintln(stdout, string(b))
		} else if res.Valid {
			digest := res.PayloadSHA256
			if len(digest) > 12 {
				digest = digest[:12]
			}
			fmt.Fprintf(stdout, "Attestation Verification: VALID (format: %s, signed: %v, commit: %s, sha256: %s)\n",
				res.Format, res.Signed, res.CommitSHA, digest)
			if res.Signed && len(expectedPub) == 0 {
				fmt.Fprintln(stderr, "warning: verified against bundle's self-embedded public key; pass `--pub <file>` to pin a trusted verifier key")
			}
		} else {
			fmt.Fprintf(stderr, "Attestation Verification: INVALID — %s\n", res.Reason)
		}
		if res.Valid {
			return 0, nil
		}
		return 1, nil
	}

	// Mode B: Bundle & Sign a new attestation artifact
	format := attest.Format(strings.ToLower(strings.TrimSpace(*formatStr)))
	if format != attest.FormatJSON && format != attest.FormatOSCAL {
		return 2, fmt.Errorf("unsupported --format '%s' (expected 'json' or 'oscal')", *formatStr)
	}

	privKey, err := attest.LoadPrivateKeyFromFileOrEnv(*keyPath)
	if err != nil {
		return 2, err
	}
	if privKey == nil && !*allowUnsigned {
		return 2, fmt.Errorf("no Ed25519 signing key provided (pass `--key <file>`, set `GRC_SIGNING_PRIVATE_KEY`, generate keys with `grc-gate keygen`, or pass `--allow-unsigned`)")
	}

	g, err := core.LoadGraph(repoRoot)
	if err != nil {
		return 2, err
	}
	ciCtx, err := DetectCIContext(*ciEventFile)
	if err != nil {
		return 2, err
	}

	scope := core.DiffScope{Staged: *staged, Base: *base}
	plan, err := core.ComputePlan(repoRoot, g, scope)
	if err != nil {
		return 2, err
	}

	effectiveOverride := *overrideReason
	if effectiveOverride == "" && ciCtx.TestOverrideApproved {
		effectiveOverride = fmt.Sprintf("CI PR label '%s'", LabelTestOverrideApproved)
	}

	overallPassed := true
	lockRep, err := core.VerifyTestLocks(repoRoot, g, plan.BaseRef, effectiveOverride)
	if err != nil {
		return 2, err
	}
	if !lockRep.Passed {
		overallPassed = false
	}
	if lockRep.OverrideUsed {
		plan.RiskTier = core.RiskHigh
		plan.Routing = core.RoutingHumanGate
	}

	var intentRep *core.IntentValidationReport
	if *intentFile != "" || (ciCtx.IsPullRequest && strings.TrimSpace(ciCtx.PRBody) != "") || fileExists(filepath.Join(repoRoot, core.DefaultPRGuideRelPath)) {
		intentRep = evaluateIntentSource(repoRoot, plan, ciCtx, *intentFile)
		if !intentRep.Passed {
			overallPassed = false
		}
	}

	scannerResults := []scanners.ScannerRunResult{}
	if !*testsOnly {
		specSet := make(map[string]struct{})
		for _, s := range plan.RequiredScanners {
			specSet[s] = struct{}{}
		}
		if *allScanners || len(plan.ChangedFiles) == 0 {
			for _, app := range g.Applications {
				for _, comp := range app.Components {
					for _, s := range comp.Enforcement.Scanners {
						specSet[s] = struct{}{}
					}
				}
			}
		}
		specs := make([]string, 0, len(specSet))
		for s := range specSet {
			specs = append(specs, s)
		}
		sort.Strings(specs)
		for _, rawSpec := range specs {
			spec, err := scanners.ParseSpec(rawSpec)
			if err != nil {
				return 2, err
			}
			res := scanners.RunScanner(repoRoot, spec)
			if !res.Passed {
				overallPassed = false
			}
			scannerResults = append(scannerResults, res)
		}
	}

	var reviewRep *reviewer.LoopedReviewReport
	if *reviewFile != "" {
		rTarget := *reviewFile
		if !filepath.IsAbs(rTarget) {
			rTarget = filepath.Join(repoRoot, rTarget)
		}
		rb, err := os.ReadFile(rTarget)
		if err != nil {
			return 2, err
		}
		var parsed reviewer.LoopedReviewReport
		if err := json.Unmarshal(rb, &parsed); err != nil {
			return 2, fmt.Errorf("invalid review JSON '%s': %w", *reviewFile, err)
		}
		if !parsed.Passed {
			overallPassed = false
		}
		reviewRep = &parsed
	}

	nowUTC := time.Now().UTC()
	var approvals []attest.ApprovalRecord
	if *approver != "" {
		approvals = append(approvals, attest.ApprovalRecord{
			Actor:     *approver,
			Role:      "human",
			Mechanism: "cli-approver-flag",
			Timestamp: nowUTC.Format(time.RFC3339),
		})
	}
	if ciCtx.HumanApproved {
		approvals = append(approvals, attest.ApprovalRecord{
			Actor:     fmt.Sprintf("github-pr-%d", ciCtx.PRNumber),
			Role:      "human",
			Mechanism: LabelHumanApproved,
			Timestamp: nowUTC.Format(time.RFC3339),
		})
	}
	if reviewRep != nil && reviewRep.Passed {
		approvals = append(approvals, attest.ApprovalRecord{
			Actor:     "grc-reviewer-3pass",
			Role:      "agent",
			Mechanism: "iso27001+iso42001+soc2-looped-review",
			Timestamp: reviewRep.GeneratedAt,
		})
	}

	commitSHA := resolveHeadCommitSHA(repoRoot)
	payload := attest.AttestationPayload{
		GeneratedAt:      nowUTC.Format(time.RFC3339),
		CommitSHA:        commitSHA,
		BaseRef:          plan.BaseRef,
		OverallPassed:    overallPassed,
		RiskTier:         plan.RiskTier,
		Routing:          plan.Routing,
		ProductIntent:    g.Vision.ProductIntent,
		Approvals:        approvals,
		Plan:             plan,
		TestLocks:        lockRep,
		IntentValidation: intentRep,
		ScannerResults:   scannerResults,
		LoopedReview:     reviewRep,
	}

	bundleBytes, sigEnv, err := attest.BuildBundle(payload, format, privKey)
	if err != nil {
		return 2, err
	}

	outPath := *output
	if outPath == "" {
		outPath = *outputShort
	}
	if outPath == "" {
		short := commitSHA
		if len(short) > 8 {
			short = short[:8]
		}
		if short == "" {
			short = "uncommitted"
		}
		ext := ".json"
		if format == attest.FormatOSCAL {
			ext = ".oscal.json"
		}
		filename := fmt.Sprintf("%s-%s%s", nowUTC.Format("20060102T150405Z"), short, ext)
		outPath = filepath.Join(repoRoot, ".grc", "evidence", filename)
	} else if !filepath.IsAbs(outPath) {
		outPath = filepath.Join(repoRoot, outPath)
	}

	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		return 2, err
	}
	if err := os.WriteFile(outPath, bundleBytes, 0o644); err != nil {
		return 2, err
	}

	if *jsonOut {
		summary, _ := json.MarshalIndent(map[string]any{
			"output_path":    outPath,
			"format":         format,
			"overall_passed": overallPassed,
			"commit_sha":     commitSHA,
			"signature":      sigEnv,
		}, "", "  ")
		fmt.Fprintln(stdout, string(summary))
	} else {
		fmt.Fprintf(stdout, "Wrote %s attestation bundle to %s\n", strings.ToUpper(string(format)), outPath)
		fmt.Fprintf(stdout, "  Commit SHA : %s | Overall Passed: %v | Signed: %v (%s)\n",
			commitSHA, overallPassed, sigEnv.Signed, sigEnv.Algorithm)
		fmt.Fprintf(stdout, "  SHA-256    : %s\n", sigEnv.PayloadSHA256)
	}
	return 0, nil
}

func printReviewHuman(w io.Writer, rep *reviewer.LoopedReviewReport) {
	status := "FAILED"
	if rep.Passed {
		status = "PASSED"
	}
	fmt.Fprintf(w, "GRC 3-Pass Looped Review: %s  (%dms, discrepancy_detected=%v)\n",
		status, rep.TotalDurationMs, rep.DiscrepancyDetected)
	for _, p := range rep.Passes {
		st := "PASS"
		if !p.Passed {
			st = "FAIL"
		}
		fmt.Fprintf(w, "\n  [%s] %s (%s/%s, %dms)\n", st, p.Title, p.Provider, p.Model, p.DurationMs)
		fmt.Fprintf(w, "    Summary: %s\n", p.Summary)
		for _, f := range p.Findings {
			loc := f.File
			if loc == "" {
				loc = "-"
			}
			ctl := f.ControlID
			if ctl == "" {
				ctl = "general"
			}
			fmt.Fprintf(w, "    * [%s] (%s) @ %s: %s\n", f.Severity, ctl, loc, f.Message)
		}
	}
}

func readGuideMarkdownOptional(repoRoot string, ciCtx CiPullRequestContext, explicitFile string) string {
	if explicitFile != "" {
		target := explicitFile
		if !filepath.IsAbs(target) {
			target = filepath.Join(repoRoot, target)
		}
		if b, err := os.ReadFile(target); err == nil {
			return string(b)
		}
	}
	if ciCtx.IsPullRequest && strings.TrimSpace(ciCtx.PRBody) != "" {
		return ciCtx.PRBody
	}
	if b, err := os.ReadFile(filepath.Join(repoRoot, core.DefaultPRGuideRelPath)); err == nil {
		return string(b)
	}
	return ""
}

func resolveHeadCommitSHA(repoRoot string) string {
	cmd := exec.Command("git", "-C", repoRoot, "rev-parse", "HEAD")
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return "working-tree"
	}
	return strings.TrimSpace(out.String())
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}
