# `grc-gate`

[![GRC Gate CI](https://github.com/0x1337c0d3/grc-gate/actions/workflows/grc-gate.yml/badge.svg)](https://github.com/0x1337c0d3/grc-gate/actions/workflows/grc-gate.yml)
![Static Binary](https://img.shields.io/static/v1?label=binary&message=7.1%20MB%20static%20%28CGO_ENABLED%3D0%29&color=00ADD8&logo=go&logoColor=white)
![Supply Chain](https://img.shields.io/static/v1?label=direct%20deps&message=2%20%28zero%20SDK%20bloat%29&color=2ea44f)
![Embedded Packs](https://img.shields.io/static/v1?label=packs&message=74%20controls%20%7C%2011%20obligations&color=6f42c1)
![Attestations](https://img.shields.io/static/v1?label=evidence&message=Ed25519%20%2B%20NIST%20OSCAL%201.1.2&color=0969da)
![MCP Ready](https://img.shields.io/static/v1?label=MCP&message=stdio%20JSON-RPC%202.0&color=ff6f00)
[![License: Apache 2.0](https://img.shields.io/static/v1?label=license&message=Apache%202.0&color=blue)](LICENSE)

### Ship at AI Speed. Pass Every Audit. Zero Spreadsheets.

**Continuous Compliance-as-Code, Pre-Merge Gatekeeper, and Live MCP Server for the AI-SDLC.**

AI coding agents write software at 10x speed—while traditional GRC tools sit outside your repository collecting quarterly screenshots and stale spreadsheets. Worse, autonomous agents have **zero awareness of your regulatory obligations**, will happily **weaken or delete failing tests** just to get a green build, and force security teams into an impossible choice: **bottleneck every PR with manual review, or ship compliance violations to production.**

**`grc-gate` eliminates that tradeoff.** Shipped as a single, zero-dependency static Go binary (`CGO_ENABLED=0`), it compiles regulatory frameworks—**ISO/IEC 27001:2022**, **ISO/IEC 42001:2023**, **SOC 2**, **NIST (SP 800-53, SSDF, AI RMF)**, **GDPR**, and the **EU AI Act**—directly into deterministic pre-merge gates, live coding-agent context, and cryptographically signed audit evidence.

---

## Why Teams Switch to `grc-gate`

| Traditional GRC & Manual Reviews | Continuous Compliance with `grc-gate` |
| :--- | :--- |
| **Quarterly audit panic** chasing screenshots and spreadsheets | **Cryptographic Ed25519 & NIST OSCAL 1.1.2 attestations** generated on every merge |
| **Coding agents flying blind**, discovering policy violations after PRs open | **Live `stdio` MCP server** feeding invariants into Antigravity, Claude Code, Cursor & Zed *before* code is written |
| **Agents deleting or weakening tests** to turn red CI builds green | **Tamper-proof SHA-256 test locks** cross-checked against Git history—fail-closed without human sign-off |
| **Every PR stuck in the same human review queue** | **Risk-tiered routing:** routine `low`-risk PRs fast-track (`agent_merge`); `high`-risk paths require `human_gate` |
| **Silent post-merge configuration & dependency drift** | **Automated circuit-breaker killswitch** halts auto-merge the moment SBOM, IaC, policy, or agent drift trips |
| **Vendor lock-in, SaaS agents, and brittle cloud webhooks** | **Single static `CGO_ENABLED=0` binary**—runs offline in milliseconds locally, in air-gapped CI, or anywhere Git runs |

---

## How It Works

`grc-gate` connects a git-native, three-tier `.grc/` governance graph (**Obligations → Controls → Applications & Observations**) directly to your coding agents and CI pipeline:

```mermaid
flowchart LR
    Packs["74 Controls & 11 Obligations\n(ISO 27001/42001, SOC 2,\nNIST, GDPR, EU AI Act)"] --> Graph[".grc/ Governance Graph\n& Application Bindings"]
    Graph <-->|"Live MCP Context\n(stdio JSON-RPC)"| Agents["AI Coding Agents\n(Antigravity, Claude, Cursor)"]
    Agents -->|"Code + PR Reviewer Guide"| Gate["Deterministic Pre-Merge Gate\n• Risk Tiering (low vs high)\n• SHA-256 Test Locks\n• SARIF Scanners & Intent Check"]
    Gate --> Review["3-Pass Isolated AI Review\n(Security, AI Safety, Mermaid-vs-Diff)"]
    Review --> Attest["Ed25519 Signed Evidence\n(Canonical JSON & NIST OSCAL 1.1.2)"]
    Attest --> Observe["Continuous Drift Observer\n& Auto-Merge Killswitch"]
```

---

## Sub-80ms Performance & Minimal Supply-Chain Footprint

Compliance shouldn't add 10 minutes to CI or pull a 500-package dependency tree into your build environment. `grc-gate` compiles to a **7.1 MB stripped static binary** (`10 MB` unstripped, `CGO_ENABLED=0`, zero `unsafe` imports) with **only 2 direct Go dependencies** (`yaml.v3` and `doublestar/v4`).

Every core governance operation finishes before you lift your finger off `Enter`:

| Operation | Command | Median (`p50`) | Max (`p100`) | Network Calls |
| :--- | :--- | ---: | ---: | :---: |
| **Offline OSCAL Signature Verification** | `grc-gate attest --verify-bundle` | **4.6 ms** | 5.1 ms | `0` |
| **Live MCP Cold-Start + Invariant Query** | `grc-gate mcp` (`get_invariants`) | **5.8 ms** | 6.4 ms | `0` |
| **Git Diff + Risk Tier Classification** | `grc-gate plan` | **37.5 ms** | 41.7 ms | `0` |
| **PR Reviewer Guide Synthesis** | `grc-gate guide` | **39.6 ms** | 42.9 ms | `0` |
| **SHA-256 Test Immutability Check** | `grc-gate lock --check` | **44.4 ms** | 47.6 ms | `0` |
| **Full Deterministic Pre-Merge Gate** *(74 controls + Git history lock diff)* | `grc-gate verify` | **71.3 ms** | 75.1 ms | `0` |
| **NIST OSCAL 1.1.2 Bundle + Ed25519 Sign** | `grc-gate attest --format oscal` | **77.5 ms** | 79.6 ms | `0` |

*Measured across 10 warm runs against this repository's live 74-control / 11-obligation `.grc/` graph on Apple M4 Pro (`darwin/arm64`; subprocess security scanner times depend on target repo size).*

---

## Six Capabilities Built for the AI-Native Enterprise

### 1. Fast-Track Safe Code, Gate High-Risk Changes
Stop treating a typo fix like an authentication rewrite. `grc-gate plan` maps every changed file against your application component graph:
- **`low` risk (`agent_merge`):** Routine changes that pass all deterministic gates move at full velocity.
- **`high` risk (`human_gate`):** Sensitive components—plus permanently sandboxed `.grc/**` governance files and `.github/**` CI workflows—mandate explicit human approval so an agent can **never** rewrite its own rules.

### 2. Stop Coding Agents from Cheating Your Test Suite
Left unchecked, an AI agent asked to "fix the build" may modify or delete a failing assertion. `grc-gate lock` hashes your compliance-critical test files into `.grc/test-locks.json` and cross-verifies them against Git base history during `grc-gate verify`. Any unauthorized edit fails closed unless a human explicitly grants an audited override—automatically escalating the PR to `high` risk.

### 3. Shift Compliance Left into the Agent's Context Window (`grc-gate mcp`)
Don't wait for CI to fail. Run `grc-gate mcp` to expose your live `.grc/` graph over the Model Context Protocol (`stdio` JSON-RPC 2.0). Agents query live invariants (`get_invariants`), pre-flight their edit plan's risk tier (`check_plan_risk`), check drift state (`check_drift`), and scaffold validated PR Reviewer Guides before opening a pull request.

### 4. 74 Enforced Controls & 11 Regulatory Obligations Out of the Box
Go from zero to governed in under a minute. Embedded directly inside the binary (`//go:embed`), `grc-gate init` scaffolds portable, path-independent packs ready to bind to any microservice or monorepo:
- **Security & Trust:** `ISO/IEC 27001:2022` (25 controls), `SOC 2` (15 controls), `NIST SP 800-53 Rev 5 & SSDF`
- **AI Governance & Safety:** `ISO/IEC 42001:2023` (16 controls), `NIST AI RMF`, `EU AI Act` (6 obligations)
- **Privacy & Data Protection:** `GDPR` (5 obligations)

### 5. Deterministic Core First—Isolated Multi-Pass AI Audit Second
Core compliance enforcement **never** relies on probabilistic LLM calls. Graph integrity, glob resolution, test-lock verification, PR intent validation (enforcing Mermaid architecture diagrams, pseudocode, and Control Impact Tables), and scanner orchestration (`gitleaks`, `semgrep`, `govulncheck`, `trivy`, `cargo-audit`, and custom adapters normalized to **SARIF 2.1.0**) execute deterministically.

Want deeper architectural scrutiny? Layer on `grc-gate review` for **three isolated LLM compliance passes** (ISO 27001 security, ISO 42001 AI safety, and SOC 2 change management + **Mermaid-vs-diff discrepancy detection** to catch misleading PR descriptions) using **Gemini, Anthropic, OpenAI/MLX, or local air-gapped Ollama models**.

### 6. Cryptographic Audit Evidence & Continuous Drift Killswitches
- **Zero-Screenshot Audits (`grc-gate attest`):** Bundle deterministic gate outputs and review verdicts into **Ed25519-signed** canonical JSON or **NIST OSCAL 1.1.2** `assessment-results` bundles that external auditors can verify offline with a single public key.
- **Self-Protecting Pipelines (`grc-gate observe`):** Continuously monitor SBOM/dependencies, Terraform/cloud IaC, governance policies, and consecutive agent rejections. If drift strikes, `grc-gate` automatically trips the `vision.yaml` killswitch—halting autonomous merges and routing 100% of PRs to `human_gate` until a human resets the circuit with an audited incident note.

---

## Built For Every Seat at the Table

- **For Engineering & Platform Leaders:** Unblock autonomous coding workflows safely—automate low-risk merges without surrendering architectural control over critical paths.
- **For CISOs & GRC Teams:** Replace point-in-time audit theater with continuous, git-native policy enforcement and machine-verifiable **NIST OSCAL 1.1.2** evidence.
- **For Developers:** Zero YAML sprawl in application code, gradual rollout with `--warn-only`, instant local CLI feedback, and automated PR Reviewer Guide generation.

---

## Get Governed in 60 Seconds

### 1. Install or Build the Static Binary

```bash
# Install directly via Go:
go install github.com/0x1337c0d3/grc-gate/cmd/grc-gate@latest

# Or compile a zero-CGO stripped static binary from source (~7.1 MB):
CGO_ENABLED=0 go build -ldflags="-s -w" -o bin/grc-gate ./cmd/grc-gate
```

### 2. Drop `.grc/` Governance into Any Repository

```bash
# Scaffold embedded ISO 27001, ISO 42001, SOC 2, NIST, GDPR & EU AI Act packs
./bin/grc-gate init --pack iso27001,iso42001,soc2,nist

# Validate graph integrity & available scanners, then lock compliance tests
./bin/grc-gate doctor
./bin/grc-gate lock
```

### 3. Enforce, Review, Attest & Observe (Local & CI)

```bash
# 1. Pre-flight risk tier (low vs high), triggered controls, and required scanners
./bin/grc-gate plan
./bin/grc-gate plan --json

# 2. Run deterministic pre-merge gates (or adopt incrementally with --warn-only)
./bin/grc-gate verify
./bin/grc-gate verify --warn-only

# 3. Scaffold & verify a PR Reviewer Guide (Mermaid + pseudocode + Control Impact Table)
./bin/grc-gate guide -o .grc/pr-guide.md
./bin/grc-gate verify --intent

# 4. Run 3-pass isolated AI compliance reviews (Cloud LLMs or local air-gapped Ollama)
./bin/grc-gate review --provider gemini -o /tmp/grc-review.json
./bin/grc-gate review --provider ollama --model qwen2.5-coder:14b

# 5. Sign & verify Ed25519 cryptographic attestations (JSON or NIST OSCAL 1.1.2)
./bin/grc-gate keygen
./bin/grc-gate attest --format oscal --key ~/.config/grc-gate/grc-ed25519.key -o .grc/evidence/latest.oscal.json
./bin/grc-gate attest --verify-bundle .grc/evidence/latest.oscal.json --pub ~/.config/grc-gate/grc-ed25519.pub

# 6. Monitor continuous SBOM/IaC/policy/agent drift & manage the auto-merge killswitch
./bin/grc-gate observe --save-baseline
./bin/grc-gate observe --scan-vulns
./bin/grc-gate reset --reason "Reviewed dependency update and refreshed baseline" --update-baseline

# 7. Connect live governance context to Antigravity, Claude Code, Cursor, or Zed
./bin/grc-gate mcp
```

---

## Architecture at a Glance

```text
cmd/grc-gate/          # Zero-CGO static CLI & stdio MCP server entrypoint
internal/core/         # Schemas, 3-tier graph resolver, risk classifier, SHA-256 test locks, PR intent validator
internal/scanners/     # gitleaks, semgrep, govulncheck, trivy, cargo-audit & custom adapters -> SARIF 2.1.0
internal/mcp/          # stdio JSON-RPC 2.0 MCP server (live resources & pre-flight compliance tools)
internal/reviewer/     # 3-pass isolated LLM compliance reviewer + Mermaid-vs-diff discrepancy detector
internal/attest/       # Ed25519 signing, offline verification & canonical JSON / NIST OSCAL 1.1.2 bundler
internal/observer/     # Runtime SBOM, IaC, policy & agent drift detector + automated killswitch circuit-breaker
packs/                 # Embedded starter packs (//go:embed — 74 controls & 11 obligations)
```

Dive deeper into the data contracts, risk sandboxing rules, and enforcement design in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

---

## License

Licensed under the Apache License, Version 2.0 ([`LICENSE`](LICENSE)).
