# Defense Playbook: Cloud Secrets Leakage

## Start-to-end defense
1. Never commit secrets; secret scanner in pre-commit/CI; .gitignore .env.
2. Short-lived, per-app, least-privilege keys; rotate on suspicion/leaver.
3. Secret manager, not plain env vars where possible; cap API keys by IP/quota.
4. Alert on unusual API use/cost spikes.

## Defensive code/config
```gitignore
.env
*.pem
credentials.json
```
```python
import os
api_key=os.environ["API_KEY"]  # injected by secret manager, never hardcoded
```
## Verify
Scanner clean on repo; old key revoked and app still works with new key.
## Quiz
1. Committed secret: why rotate even after deleting commit? 2. Least-privilege key example? 3. Cost alert purpose?
