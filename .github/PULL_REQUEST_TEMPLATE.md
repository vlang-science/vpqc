## Linked Issue
<!--
Required by Danger.js: a closing/reference keyword followed by the issue, on its own line.
Accepted: Closes|Fixes|Resolves|Refs|Part of + #123, owner/repo#123, or a full issue URL.
A bare #123 or a PR number in the title does not count. Text in HTML comments is ignored.
-->
Closes #

## Summary
<!-- Describe what this PR changes and why; link ROADMAP.md / Project #5 context. -->

## Architecture & Module Placement
- [ ] This change fits into canonical existing modules documented in `AGENTS.md` and
  `docs/ARCHITECTURE.md` (no unnecessary new top-level directories or submodules).
- [ ] Strict `ADR-004` isolation preserved (`v.mod` has `dependencies: []`; zero imports of `vsl`,
  `vtl`, or `vql`).
- [ ] `x.crypto.slhdsa` remains strictly isolated inside `slhdsa/slhdsa_d_vpqc_slhdsa_openssl.v`
  with paired `_d_*` / `_notd_*` files synchronized (zero `-lcrypto` linkage in default builds).
- [ ] Production randomness uses `crypto.rand.bytes`; sensitive ephemeral buffers use `zeroize`.

## Verification Checklist
- [ ] `python3 tools/check_isolation.py --root .` passes
- [ ] `python3 tools/audit_public_docs.py --root . --summary` reports `missing_public_docs=0`
- [ ] `v -no-parallel -cc gcc fmt -verify .` passes
- [ ] `v check-md -hide-warnings` passes on modified Markdown files
- [ ] `node --test .github/danger/dangerfile.test.mjs` passes
- [ ] Scoped package tests and examples pass (`./bin/test`)
