# Join midollo

Freestanding Blood subsystems running natively inside Linux vmlinux (AArch64) plus the kblood-compile verifier SDK.

- Live site: https://tedin7.github.io/midollo/
- Source: https://github.com/tedin7/midollo
- Issues: https://github.com/tedin7/midollo/issues

## Pick a task in 60 seconds

1. Clone and verify locally:
   ```sh
   git clone https://github.com/tedin7/midollo.git && cd midollo && ./sdk/test-all.sh
   ```
2. Check open `good first issue` tickets at https://github.com/tedin7/midollo/issues.
3. Send your coding agent with this prompt:
   > Clone https://github.com/tedin7/midollo, install the skill (`npx skills add tedin7/midollo`), read `AGENTS.md` and `CONTRIBUTING.md`, pick an open `good first issue`, implement the smallest clean fix, run `./sdk/test-all.sh`, and open a PR summary.

## Ground rules

- Small, focused PRs with verifiable behavior tests.
- Keep existing safety guarantees intact (no new capabilities/FFI unless discussed first).
- Be clear about AI assistance and test results in your PR description.
