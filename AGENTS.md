# Repository working agreements

## Project boundaries

- This repository is the generic, open-source OTA platform. Do not add Juridicto business logic to the engine.
- Keep changes inside the worker's assigned package or directory. Coordinate shared-contract changes with the Control Plane owner.
- Preserve the Phase 0 audit and architecture decisions. If implementation evidence invalidates a decision, document the evidence and propose an ADR update.
- Never deploy, publish to production, rotate production keys, or push branches without explicit authorization.

## Git identity and commits

- Every commit must be authored and committed as GitHub account `ambroise1219`, using `ambroise1219 <106817709+ambroise1219@users.noreply.github.com>`.
- Every commit must be GPG-signed with the repository-configured signing key.
- Before finishing, verify each commit with `git verify-commit` and inspect author, committer, and signature status with `git show -s --format=fuller --show-signature HEAD`.
- Make small, atomic commits by coherent task. Use Conventional Commit messages. Do not combine unrelated packages or concerns in one commit.
- Do not push commits or create remote resources.

## Engineering

- Read relevant source and package instructions before editing. Add tests for security-sensitive and behavior-changing code.
- Do not claim an integration is operational unless it is exercised. Report tests that could not run.
- Never commit secrets, credentials, real signing keys, `.env` files, generated build output, or private source maps.
- Prefer the existing TypeScript/Bun toolchain. Keep dependencies minimal and justify new dependencies.
- Update documentation when a public contract or operational behavior changes.
