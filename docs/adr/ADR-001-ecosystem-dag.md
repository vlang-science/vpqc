# ADR-001: Ecosystem Dependency DAG & Module Boundaries

- **Status:** Accepted
- **Date:** 2026-12-10
- **Scope:** `vlang-science` (`vsl`, `vtl`, `vql`, `vpqc`)

## Context

The Vlang Science ecosystem spans numerical computing (`vsl`), tensors/autograd/deep learning
(`vtl`), quantum computing/simulation (`vql`), and post-quantum cryptography (`vpqc`). Mixing
numerical/ML/GPU/quantum-simulation dependencies into security-critical cryptography introduces
unnecessary attack surface, native library conflicts, and audit bloat.

## Decision

Enforce an acyclic, strictly separated module dependency DAG:

```text
               V Stdlib (crypto.*, x.crypto.*, math.*, sync.*)
                 |                       |
      +----------+----------+            +----------------------+
      |                     |                                   |
      v                     v                                   v
vlang-science/vsl     vlang-science/vql                  vlang-science/vpqc
(dependencies: [])    (dependencies: [])                 (dependencies: [])
      |               [optional vsl adapter subpkg]      [ZERO vsl/vtl/vql deps]
      v
vlang-science/vtl
(dependencies: ['vsl@v<version>'])
```

1. `vpqc` MUST declare `dependencies: []` in `v.mod` and MUST NEVER import `vsl`, `vtl`, or `vql`.
2. `vsl` keeps `dependencies: []` and never imports `vtl`, `vql`, or `vpqc`.
3. `vtl` depends lockstep on `vsl@v<version>` and never imports `vql` or `vpqc`.
4. `vql` keeps Pure-V core `dependencies: []`.

## Consequences

- `vpqc` remains auditable with zero numerical/GPU/Python dependencies.
- CI enforces this boundary via `tools/check_isolation.vsh`.
