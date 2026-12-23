# Contributing to VPQC

Thank you for contributing to `vpqc`! Because `vpqc` implements security-critical post-quantum
cryptography, all contributions follow strict issue-first, isolation, and verification rules.

## Step 0 — Issue First

- Every PR (except Dependabot/bot dependency updates) MUST link an existing GitHub issue in the
  PR description using a keyword such as `Closes #123`, `Fixes #123`, `Resolves #123`, `Refs
  #123`, or `Part of #123` outside HTML comments.
- **Exception:** Suspected security vulnerabilities MUST follow [`SECURITY.md`](SECURITY.md)
  private advisories, never public issues.

## Local Verification Checklist

Run all checks from `~/.vmodules`:

```bash
v run vpqc/tools/check_isolation.vsh --root vpqc
v run vpqc/tools/audit_public_docs.vsh --root vpqc --summary
python3 vpqc/tools/verify_cryptography.py
node --test vpqc/.github/danger/dangerfile.test.mjs
v -no-parallel -cc gcc fmt -verify ./vpqc
./vpqc/bin/test
```
