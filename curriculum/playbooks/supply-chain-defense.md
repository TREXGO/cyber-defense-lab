# Defense Playbook: Supply-Chain Compromise

## Start-to-end defense
1. Pin exact versions + lockfiles; review dependency updates/diffs.
2. Verify provenance/signatures where available; use trusted registries/mirrors.
3. Least-privilege CI tokens, short-lived; no secrets in build logs.
4. SBOM + vulnerability scanning in CI; delay brand-new releases for critical deps.
5. Vendor access: least privilege, MFA, review quarterly.

## Defensive code/config
```bash
# Python: pin + hash-check concept
pip install --require-hashes -r requirements.txt
# Node: reproducible install from lockfile
npm ci
```
## Verify
CI fails if lockfile changed without review; token scopes listed and minimal.
## Quiz
1. Why pin versions? 2. Lockfile purpose? 3. Why short-lived CI tokens?
