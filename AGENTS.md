# lemmalog — agent instructions

- **Stage:** implementation (reread this file after every context compaction).
- **Repo role:** Rust Datalog engine + MCP server/REPL and agent skill for LLM memory.
- **Build:** `cargo build (or cargo build --release)`.
- **Test:** `cargo test`.
- **Conventions / rules:** Run cargo test before commits; keep `docs`/design status log honest; do not modify vendored target or publish private stores.
- **Work tracking:** this repo's `.beads` board (`br` from the repo root); standing rules live in `~/.hermes/skills/system/standing-standards/SKILL.md`. Keep project-specific conventions here; no beads workflow block.

## Verification before claiming done

1. Run the test command above (or the documented manual check when no suite exists) and record the command/output.
2. Check `git status --short` so only intended files changed; commit with the bead id when tracked.
