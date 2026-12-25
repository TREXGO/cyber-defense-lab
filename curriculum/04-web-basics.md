# Module 04: Web Basics: SQLi/XSS Defense

**Topic:** input handling, output encoding · **Time:** ~45–60 min · **Prerequisite:** previous module (or start here if teacher advises)

## Objectives
By the end you can:
1. Explain in simple words how input handling, output encoding failures let attackers in.
2. Name the defensive controls that stop or limit this class of attack.
3. Apply a checklist to your own/local system and verify it works.

## Incident examples from this dataset
cPanel & WHM mass hacking (2026-04/05), Oracle PeopleSoft (2026-05/06) — check dataset attack-type column; concepts taught defensively. Read them with `python3 teach.py explain <name>` and the monthly files in `../incidents/`. Teacher: use simple-example column first, mark unverified claims, never invent tools.

## Step-by-step lesson (teacher follows this order)
1. Story: one incident, simple analogy.
2. Weakness: what defence was missing/failed.
3. Defence concept: controls for input handling, output encoding, explained for beginners.
4. Checklist walkthrough (below), one item at a time.
5. Lab (below) on learner's own/local system only.
6. Quiz (below); wait for answers, then reveal + correct gently.
7. One action to do today; record progress (module, date, quiz score).

## Related playbooks
- [Apache Server Hardening](playbooks/apache-server-hardening.md) — step-by-step Apache config defence (version banners, headers, TLS, ModSecurity, rate limiting)
- [SQL Injection Defense](playbooks/sql-injection-defense.md) · [XSS Defense](playbooks/xss-defense.md)

## Hands-on defensive lab (own/local system only)
- Inventory: list your own accounts/devices/apps relevant to input handling, output encoding; mark which have the control on/off. No scanning/testing other people's systems.
- Fix one gap: enable/rotate/patch/backup/log as applicable to this module, on your own system.
- Verify: re-check setting, test login/restore/alert on your own system, screenshot/note result.
- Write 3 lines: what was weak, what you changed, how you verified.

## Checklist
- [ ] Control enabled everywhere it applies (not just one account/device)
- [ ] Old/unused access, keys, devices removed
- [ ] Recovery method tested (not just configured)
- [ ] Alerts/logs on, and you know where to see them
- [ ] Review date set (monthly)

## Quiz
1. In the example incident, what was the main weakness?
2. Which single defence would have stopped or limited it most, and why?
3. What will you check first on your own system today?
(Teacher: answers come from incident row's How/Why columns; accept plain-language answers.)
