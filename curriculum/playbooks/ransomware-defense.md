# Defense Playbook: Ransomware

## Start-to-end defense
1. 3-2-1 backups: 3 copies, 2 media, 1 offline/immutable; test restores.
2. Patch edge/VPN; MFA on remote access; least privilege; segment network.
3. EDR/antivirus on; disable macros from internet files; email filtering.
4. Alert on mass file changes/shadow-copy deletion (detection concept).
5. Incident plan: isolate, preserve evidence, restore from clean backup, communicate.

## Defensive code/config
Backup verification script concept (own system):
```bash
#!/bin/sh
# restore one file to temp dir weekly and checksum it
mkdir -p /tmp/restore-test && cp /backup/latest/sample.txt /tmp/restore-test/ && sha256sum /tmp/restore-test/sample.txt
```
## Verify
Timed restore drill on own files; record minutes + gaps.
## Quiz
1. Why offline/immutable backup? 2. First action on suspected ransomware? 3. Why test restores?
