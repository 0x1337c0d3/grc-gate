package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os/exec"
	"strings"

	"github.com/0x1337c0d3/grc-gate/internal/core"
	"github.com/0x1337c0d3/grc-gate/internal/observer"
)

func cmdObserve(repoRoot string, args []string, stdout, stderr io.Writer) (int, error) {
	fs := flag.NewFlagSet("observe", flag.ContinueOnError)
	fs.SetOutput(stderr)
	saveBaseline := fs.Bool("save-baseline", false, "Snapshot current dependency & governance hashes to .grc/evidence/drift-baseline.json")
	recordRejection := fs.String("record-rejection", "", "Record an agent gate rejection reason into .grc/evidence/agent-telemetry.json before evaluating")
	outOfScope := fs.Bool("out-of-scope", false, "Mark --record-rejection as an out-of-scope sandbox attempt")
	sbomFile := fs.String("sbom", "", "Optional CycloneDX or SPDX JSON SBOM file path")
	iacFile := fs.String("iac", "", "Optional Terraform plan JSON or cloud IaC drift report path")
	telemetryFile := fs.String("telemetry-file", "", "Optional override path for agent telemetry JSON")
	scanVulns := fs.Bool("scan-vulns", false, "Run installed SCA scanners (govulncheck, trivy) for newly disclosed CVEs")
	dryRun := fs.Bool("dry-run", false, "Evaluate drift without mutating .grc/vision.yaml or writing incident files")
	warnOnly := fs.Bool("warn-only", false, "Audit mode: exit 0 even if drift is detected")
	jsonOut := fs.Bool("json", false, "Emit machine-readable JSON output")
	if err := fs.Parse(args); err != nil {
		return 2, err
	}

	if *saveBaseline {
		bl, err := observer.SaveBaseline(repoRoot, *sbomFile)
		if err != nil {
			return 2, err
		}
		if *jsonOut {
			b, _ := json.MarshalIndent(bl, "", "  ")
			fmt.Fprintln(stdout, string(b))
		} else {
			fmt.Fprintf(stdout, "Saved drift baseline to %s (commit: %s, manifests: %d, governance_files: %d)\n",
				observer.BaselineRelPath, bl.CommitSHA, len(bl.ManifestDigests), len(bl.GovernanceHashes))
		}
		return 0, nil
	}

	if strings.TrimSpace(*recordRejection) != "" {
		if _, err := observer.RecordAgentOutcome(repoRoot, false, *outOfScope, *recordRejection); err != nil {
			return 2, err
		}
	}

	g, err := core.LoadGraph(repoRoot)
	if err != nil {
		return 2, err
	}

	rep, err := observer.Evaluate(repoRoot, g, observer.ObserveOptions{
		SBOMFile:      *sbomFile,
		IaCDriftFile:  *iacFile,
		TelemetryFile: *telemetryFile,
		ScanVulns:     *scanVulns,
		DryRun:        *dryRun,
	})
	if err != nil {
		return 2, err
	}

	if *jsonOut {
		b, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Fprintln(stdout, string(b))
	} else {
		printObserveHuman(stdout, rep)
	}

	if !rep.DriftDetected || *warnOnly {
		return 0, nil
	}
	return 1, nil
}

func cmdReset(repoRoot string, args []string, stdout, stderr io.Writer) (int, error) {
	fs := flag.NewFlagSet("reset", flag.ContinueOnError)
	fs.SetOutput(stderr)
	reason := fs.String("reason", "", "Required incident resolution note explaining why the killswitch is being reset")
	actor := fs.String("actor", "", "Human maintainer identity (defaults to git user.email)")
	updateBaseline := fs.Bool("update-baseline", false, "Also refresh .grc/evidence/drift-baseline.json to current state")
	jsonOut := fs.Bool("json", false, "Emit machine-readable JSON output")
	if err := fs.Parse(args); err != nil {
		return 2, err
	}

	effectiveActor := strings.TrimSpace(*actor)
	if effectiveActor == "" {
		effectiveActor = defaultGitActor(repoRoot)
	}

	// Validate graph exists before resetting
	if _, err := core.LoadGraph(repoRoot); err != nil {
		return 2, err
	}

	receipt, err := observer.ResetKillswitch(repoRoot, effectiveActor, *reason, *updateBaseline)
	if err != nil {
		return 2, err
	}

	if *jsonOut {
		b, _ := json.MarshalIndent(receipt, "", "  ")
		fmt.Fprintln(stdout, string(b))
	} else {
		fmt.Fprintln(stdout, "Killswitch Reset: ACTIVE (auto-merge routing restored for low-risk changes)")
		fmt.Fprintf(stdout, "  Actor   : %s\n  Reason  : %s\n  Receipt : %s\n",
			receipt.Actor, receipt.IncidentNote, receipt.ReceiptPath)
		if receipt.BaselineRefreshed {
			fmt.Fprintf(stdout, "  Baseline: Refreshed %s\n", observer.BaselineRelPath)
		}
	}
	return 0, nil
}

func printObserveHuman(w io.Writer, rep *observer.ObservationReport) {
	status := "CLEAN (No Drift)"
	if rep.DriftDetected {
		status = "DRIFT DETECTED"
	}
	fmt.Fprintf(w, "GRC Observe: %s\n", status)
	fmt.Fprintf(w, "Killswitch : %s", strings.ToUpper(string(rep.EffectiveKillswitch)))
	if rep.KillswitchTrippedNow {
		fmt.Fprint(w, "  [CIRCUIT BREAKER TRIPPED — low-risk auto-merges suspended!]")
	}
	fmt.Fprintln(w)

	fmt.Fprintln(w, "\nObservations:")
	for _, o := range rep.Observations {
		tag := "OK   "
		if o.DriftDetected {
			tag = "DRIFT"
		}
		fmt.Fprintf(w, "  [%s] %-22s (%s): %s\n", tag, o.Category, o.Source, o.Details)
	}
	if rep.IncidentArtifact != "" {
		fmt.Fprintf(w, "\nIncident Artifact: %s\n", rep.IncidentArtifact)
	}
}

func defaultGitActor(repoRoot string) string {
	cmd := exec.Command("git", "-C", repoRoot, "config", "user.email")
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err == nil {
		if email := strings.TrimSpace(out.String()); email != "" {
			return email
		}
	}
	return "human-maintainer"
}
