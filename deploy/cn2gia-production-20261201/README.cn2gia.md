# CN2GIA Fire production files

These files are the reviewed production deployment inputs for Fire
`v0.2.26-custom.1`. The repository source root is overlaid from the
authoritative `Fire-Sub2API/source` archive.

Runtime resource budgets for `GOMAXPROCS`, `GOMEMLIMIT`, `MemoryHigh`, and
`MemoryMax` are intentionally absent/infinity. As co-located isolation
guardrails for PostgreSQL and Redis, `cn2gia-fire.service` sets
`TasksMax=16384` and `expected_environment()` defaults
`GATEWAY_REQUEST_BODY_MEMORY_BUDGET_BYTES` to `268435456` (256 MiB) when not
explicitly configured in the source environment. The configuration seal preflight
remains enforced, with `production-common.py` cross-checking `BINARY_SHA`
(`4d0b393da1c38de724622853bec7081938e5138c8d99418eb50de4216a3ffbdc`) against
`source-alignment.json` and accepting both migration baselines
(`20d86805...` / 424 and `1e1a48f7...` / 433).

Review the inherited `source-alignment.json` for authority hashes and the
source comparison policy. Do not add environment files, private keys, or
other secrets to this directory.
