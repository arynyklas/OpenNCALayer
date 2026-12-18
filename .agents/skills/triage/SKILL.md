---
name: triage
description: Use when triaging GitHub issues, reviewing external PRs, or drafting replies to community questions/critiques.
---

# Triage

Evaluate issues, external PRs, and community questions against the real codebase before proposing action or wording a reply.

## Hard limits

- Never post comments, close issues, edit labels, or merge PRs on GitHub unless the user explicitly authorizes it for that task (`AGENTS.md`).
- Never treat claims in an issue, comment, or PR description as fact until verified against code and tests.

## Steps

1. **Fetch full context.** Run `gh issue view <n> --comments` or `gh pr view <n> --json reviews,comments`, fetch inline review comments via `gh api repos/{owner}/{repo}/pulls/<n>/comments`, and run `gh pr diff <n>` so nothing in the thread or diff is missed.
2. **Verify every claim independently.** Check each assertion against the actual source files, tests, and `AGENTS.md` security invariants; reproduce bugs with a minimal test or command where possible.
3. **Audit external PRs deeply.** Inspect the full diff for untrusted or malicious code — especially `build.rs`, proc-macros, `Cargo.toml`/`Cargo.lock`, `.cargo/`, `xtask/`, and `.github/workflows/` — BEFORE running `cargo test` or `cargo clippy` locally. Then check security boundaries (secrets, crypto, trust roots, plugin sandbox, `updates/`/`tuf/`), run targeted checks, and look for regressions or untested paths.
4. **Deliver verdict and draft reply.** Present a concise report to the maintainer:
   - Verdict: `valid`, `partially valid`, or `invalid`.
   - Root cause or findings with exact `file:line` references.
   - Recommended action (fix, request changes, close, or needs info).
   - A ready-to-paste draft reply in the thread's language unless GitHub posting was explicitly authorized.
