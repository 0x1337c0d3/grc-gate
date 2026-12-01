# `grc-gate` Architecture Specification

`grc-gate` implements **Continuous Compliance-as-Code** for the AI-assisted Software Development Lifecycle (AI-SDLC). Written in Go (`github.com/0x1337c0d3/grc-gate`) as a zero-CGO static binary (`CGO_ENABLED=0`), it compiles human-authored regulatory intent into deterministic pre-merge CI gates and live coding-agent context.

---

## 1. Bridging GRC to the Six AI-SDLC Non-Negotiables

Traditional GRC tools sit outside the repository as retrospective dashboards, while coding agents operate inside the repository with zero awareness of regulatory invariants. `grc-gate` binds a three-tier GRC graph directly to six AI-SDLC non-negotiables:

| GRC Tier | `.grc/` Artifacts | AI-SDLC Mechanisms |
| :--- | :--- | :--- |
| **1. Obligations** *(Laws, Regulators, Contracts)* | `.grc/obligations/*.yaml`, `.grc/vision.yaml` | **(05) Machine-Readable Vision** & **(06) Risk-Based PRs** (`low` = `agent_merge`, `high` = `human_gate`) |
| **2. Controls** *(ISO 27001, ISO 42001, SOC 2, NIST)* | `.grc/controls/*.yaml` *(portable packs)* | **(01) Looped Reviews** & **(04) Test-Driven Locks** (SHA-256 immutable compliance tests) |
| **3. Applications & Observations** *(Code, Infra, Telemetry)* | `.grc/applications/*.yaml`, `.grc/policies/*.yaml`, `.grc/test-locks.json`, `.grc/evidence/` | **(02) Security Scans**, **(03) PR Reviewer Guides** (Mermaid + pseudocode), & **(05) Drift Killswitches** |

---

## 2. Guiding Architectural Rules

1. **Strict Separation of Deterministic vs. Probabilistic Enforcement:**
   - **Deterministic (`internal/core`, `internal/scanners`):** Graph referential integrity, glob path resolution, hardcoded high-risk sandboxing, SHA-256 test immutability locks, PR Mermaid/pseudocode/table validation, and static/secret/SCA scanners. Zero LLM calls; runs in milliseconds locally (plus subprocess scanner execution).
   - **Probabilistic (`internal/reviewer`):** Three isolated LLM review passes (ISO 27001 security, ISO 42001 AI safety, SOC 2 change management + Mermaid-vs-diff discrepancy check).
2. **Portable Packs vs. Repo-Specific Application Bindings:**
   - `.grc/obligations/*.yaml` and `.grc/controls/*.yaml` contain zero repository-specific file paths, embedded into the Go binary via `//go:embed` (`packs.FS`) so teams can install and upgrade upstream packs (`grc-gate init --pack iso27001,iso42001,soc2`) cleanly.
   - `.grc/applications/*.yaml` binds repository components (`paths`, `immutable_tests`, `scanners`, optional `risk_override`) to control IDs.
3. **Permanent High-Risk Governance Sandbox:**
   - `.grc/**` and CI workflow definitions (`.github/**`, `.gitlab-ci.yml`) are hardcoded in `internal/core` as permanently `high`-risk (`human_gate`), ensuring no coding agent can weaken controls, obligations, vision invariants, or `.grc/test-locks.json` without mandatory human sign-off.
4. **Tamper-Proof Test Immutability:**
   - `.grc/test-locks.json` records SHA-256 digests of every file declared in `immutable_tests`.
   - `grc-gate verify` validates locked tests both against `.grc/test-locks.json` on disk and against `<base>:.grc/test-locks.json` / `<base>:<test_path>` in Git history. Modifying or deleting a locked test fails closed unless an explicit human override (`grc-test-override-approved` PR label in CI or `--override-reason` locally) is present—which always escalates the change to `high` risk.
5. **Killswitch Escalation:**
   - When `.grc/vision.yaml` has `killswitch.state: tripped`, `internal/core` suspends all `low`-risk `agent_merge` routing and promotes every change to `high`-risk `human_gate` until reset by a human maintainer.

---

## 3. Go Package Architecture (`github.com/0x1337c0d3/grc-gate`)

- **`cmd/grc-gate` (Phase 1 & 2 — Active):** `grc-gate` binary (`init`, `doctor`, `lock`, `plan`, `guide`, `verify`, `mcp`) with human-readable reports and machine-readable `--json` output, plus GitHub Actions `GITHUB_EVENT_PATH` PR label and PR body verification.
- **`internal/core` (Phase 1 & 2 — Active):** YAML/JSON schemas, Obligation → Control ← Application graph resolver, `doublestar` glob matcher, Git diff resolver, risk classifier, SHA-256 test-lock manager, and deterministic PR Reviewer Guide validator.
- **`internal/scanners` (Phase 1 — Active):** Subprocess scanner orchestrator normalizing `gitleaks`, `semgrep` (including `.grc/policies/*.yaml`), `govulncheck`, `trivy`, `cargo-audit`, and `custom:<name>:<cmd>` outputs into SARIF 2.1.0 summaries.
- **`internal/mcp` (Phase 2 & 4 — Active):** `stdio` JSON-RPC 2.0 MCP server exposing `grc://vision`, `grc://graph`, `get_invariants`, `check_plan_risk`, `generate_reviewer_guide_template`, `validate_reviewer_guide`, and `check_drift` to live coding agents.
- **`internal/reviewer` (Phase 3 — Active):** Three-pass isolated LLM review orchestrator (`ISO 27001`, `ISO 42001`, `SOC 2` + Mermaid-vs-diff discrepancy check) supporting Gemini, OpenAI-compatible/MLX, Anthropic, and local Ollama endpoints.
- **`internal/attest` (Phase 3 — Active):** Ed25519 cryptographic signing, offline verification, and canonical JSON / NIST OSCAL 1.1.2 `assessment-results` attestation bundler.
- **`internal/observer` (Phase 4 — Active):** Runtime dependency/SBOM, Terraform/cloud IaC, governance policy, and agent behavioral drift monitor + automated `vision.yaml` circuit-breaker killswitch (`observe` & `reset`).
- **`packs` (Embedded `embed.FS`):** 74 SDLC-enforceable controls and 11 regulatory obligations across `iso27001` (25 controls), `iso42001` (16 controls), `soc2` (15 controls), `nist` (18 controls across SP 800-53 Rev 5, SSDF, and AI RMF), `gdpr` (5 obligations), and `eu-ai-act` (6 obligations).
