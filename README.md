# `grc-gate`

**Continuous Compliance-as-Code for the AI-SDLC.**

`grc-gate` is a single static Go binary (`CGO_ENABLED=0`) and git-native `.grc/` governance scaffold that binds **Obligations → Controls → Applications & Observations** directly into AI-assisted development workflows and CI pre-merge gates.

Instead of treating GRC as retrospective screenshots and spreadsheets outside the repository, `grc-gate` compiles regulatory intent (`GDPR`, `EU AI Act`, `ISO/IEC 27001:2022`, `ISO/IEC 42001:2023`, `SOC 2`, `NIST SP 800-53 / SSDF / AI RMF`) into deterministic pre-merge invariants:

- **Portable 3-Tier `.grc/` Graph:** Reusable `obligations/` and `controls/` packs paired with repo-specific `applications/` component bindings.
- **Risk-Tiered PR Routing (`low` vs `high`):** Routine `low`-risk changes route to `agent_merge`; `high`-risk changes (including hardcoded `.grc/**` and CI workflow sandboxes, or any change while the drift killswitch is `tripped`) require `human_gate` approval.
- **Tamper-Proof Test Immutability Locks:** SHA-256 lockfile (`.grc/test-locks.json`) cross-checked against Git base history so coding agents can never weaken or delete compliance tests to turn a failing build green.
- **Unified Scanner Orchestration:** Runs `gitleaks`, `semgrep` (including repo-local `.grc/policies/*.yaml`), `govulncheck`, `trivy`, `cargo-audit`, or `custom:<name>:<cmd>` adapters and normalizes results to SARIF 2.1.0 summaries.
- **Live Agent MCP Server (`grc-gate mcp`) & PR Reviewer Guides (`--intent`):** Exposes live invariants over `stdio` JSON-RPC 2.0 MCP and enforces Mermaid diagrams + pseudocode + Control Impact Tables on PRs.

---

## Quickstart

### Install or Build Static Binary

```bash
# Install directly via Go:
go install github.com/0x1337c0d3/grc-gate/cmd/grc-gate@latest

# Or build locally from source:
CGO_ENABLED=0 go build -o bin/grc-gate ./cmd/grc-gate
./bin/grc-gate --help
```

### Initialize `.grc/` in Any Repository

```bash
./bin/grc-gate init --pack iso27001,iso42001,soc2,nist
./bin/grc-gate doctor
./bin/grc-gate lock
```

### Plan, Guide & Verify Changes (Local & CI)

```bash
# Inspect risk tier, triggered controls/obligations, locked tests, and required scanners
./bin/grc-gate plan
./bin/grc-gate plan --json

# Run deterministic compliance gates (graph integrity, SHA-256 test locks, scanners, CI PR gates)
./bin/grc-gate verify

# Audit / gradual adoption mode (reports violations without failing the exit code)
./bin/grc-gate verify --warn-only

# Generate & validate a PR Reviewer Guide (Mermaid + pseudocode + Control Impact Table)
./bin/grc-gate guide -o .grc/pr-guide.md
./bin/grc-gate verify --intent

# Run 3-pass isolated LLM compliance reviews (Gemini, OpenAI/MLX, Anthropic, or local Ollama)
./bin/grc-gate review --provider gemini -o /tmp/grc-review.json
./bin/grc-gate review --provider ollama --model qwen2.5-coder:14b

# Generate Ed25519 keys, sign JSON or NIST OSCAL 1.1.2 attestations, and verify offline
./bin/grc-gate keygen
./bin/grc-gate attest --key ~/.config/grc-gate/grc-ed25519.key --review-file /tmp/grc-review.json
./bin/grc-gate attest --format oscal --key ~/.config/grc-gate/grc-ed25519.key -o .grc/evidence/latest.oscal.json
./bin/grc-gate attest --verify-bundle .grc/evidence/latest.oscal.json --pub ~/.config/grc-gate/grc-ed25519.pub

# Monitor continuous dependency/SBOM, IaC, policy, and agent behavioral drift & manage killswitches
./bin/grc-gate observe --save-baseline
./bin/grc-gate observe --scan-vulns
./bin/grc-gate reset --reason "Reviewed dependency update and refreshed baseline" --update-baseline

# Run the live stdio MCP server for coding agents (Antigravity, Claude Code, Cursor, Zed)
./bin/grc-gate mcp
```

---

## Go Module Layout

```text
cmd/grc-gate/          # Static CLI & MCP server entrypoint
internal/core/         # Schemas, graph resolver, risk classifier, SHA-256 test locks, PR intent validator
internal/scanners/     # gitleaks, semgrep, govulncheck, trivy, cargo-audit, custom -> SARIF 2.1.0
internal/mcp/          # stdio JSON-RPC 2.0 MCP server (grc://vision, grc://graph, 4 tools)
internal/reviewer/     # Phase 3 3-pass looped LLM review interfaces
internal/attest/       # Phase 3 Ed25519 + JSON/OSCAL attestation interfaces
internal/observer/     # Phase 4 runtime drift & killswitch interfaces
packs/                 # Embedded starter packs (//go:embed controls/*.yaml obligations/*.yaml)
```

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for full data contracts and the 4-phase roadmap.

---

## License

Licensed under the Apache License, Version 2.0 ([`LICENSE`](LICENSE)).
