# AGENTS.md — midollo

## Purpose
Freestanding Blood subsystems running natively inside Linux vmlinux (AArch64) plus the kblood-compile verifier SDK.

## Commands
- Install / setup: `git clone https://github.com/tedin7/midollo.git && cd midollo && ./sdk/test-all.sh`
- Verify: `./sdk/test-all.sh`

## Rules for Coding Agents
- Read `README.md`, `CONTRIBUTING.md`, and `skills/midollo/SKILL.md` before editing.
- Make minimal, surgical changes; do not refactor unrelated code.
- Preserve safety constraints (bounds checks, privacy headers, `caps: []` where declared).
- Run `./sdk/test-all.sh` after edits and report exact pass/fail results.
- Never commit secrets, credentials, or local machine paths.
