---
trigger: always_on
description: Enforces AI-SDLC Continuous Compliance-as-Code rules via .grc/, grc-gate CLI, and the grc-gate MCP server.
---

# AI-SDLC Governance & Compliance Rules (`grc-gate`)

This repository dogfoods **`grc-gate`** (Go CLI + MCP server) for Continuous Compliance-as-Code:

1. **Query Live Invariants First:** Before making architectural changes, query the `grc-gate` MCP server (`get_invariants` / `check_plan_risk` or `grc://vision`) or check `.grc/vision.yaml` and `.grc/applications/grc-gate.yaml`.
2. **Respect Locked Compliance Tests:** Never modify, delete, or weaken any test listed in `.grc/test-locks.json` (such as `internal/core/invariants_test.go`) unless a human user explicitly requests updating a compliance test and authorizes regenerating locks via `./bin/grc-gate lock` (or `go run ./cmd/grc-gate lock`).
3. **High-Risk Sandbox Awareness:** Modifications to `.grc/**`, `.github/**`, or `internal/core/**` elevate changes to **`high` risk (`human_gate`)**.
4. **PR Reviewer Guides:** When preparing a pull request, generate a template via `./bin/grc-gate guide` (or MCP `generate_reviewer_guide_template`) containing a valid Mermaid diagram, completed pseudocode, and a complete Control Impact Table, and verify it with `./bin/grc-gate verify --intent`.
5. **Pre-Completion Verification:** Always rebuild `CGO_ENABLED=0 go build -o bin/grc-gate ./cmd/grc-gate` and run `./bin/grc-gate plan` and `./bin/grc-gate verify` before concluding code changes.
