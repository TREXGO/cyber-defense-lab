#!/usr/bin/env python3
"""Defensive incident teacher. Stdlib only. No exploitation instructions."""
import argparse, datetime, pathlib, random, re, sys
ROOT = pathlib.Path(__file__).resolve().parent
FIELDS = ["when","what","how","attack_type","tools","simple_example","why","impact"]
def parse_incidents(root=ROOT):
    out=[]
    for f in sorted((root/"incidents").glob("20*.md")):
        for line in f.read_text(encoding="utf-8",errors="ignore").splitlines():
            if not line.startswith("|") or "---" in line: continue
            cells=[c.strip() for c in line.strip().strip("|").split("|")]
            if len(cells)<8 or cells[0].lower().startswith("when"): continue
            d=dict(zip(FIELDS,cells[:8])); d["month"]=f.stem; out.append(d)
    return out
def search(incidents,term):
    t=term.lower(); return [i for i in incidents if t in " ".join(i.values()).lower()]
def explain(i):
    return (f"# {i['what']} ({i['when']}, {i['month']})\n\n"
      f"Simple example: {i['simple_example']}\n\nHow it happened: {i['how']}\n"
      f"Attack type: {i['attack_type']}\nTools reportedly used: {i['tools']}\n"
      f"Why it succeeded / defensive lesson: {i['why']}\nImpact: {i['impact']}\n\n"
      "Defensive checklist: patch edge systems, enforce MFA, rotate secrets, "
      "least-privilege access, tested backups, log/alert on valid-credential abuse.\n")
def quiz(incidents,seed=None,n=3):
    if not incidents: return []
    rng=random.Random(seed); picks=rng.sample(incidents,min(n,len(incidents)))
    qs=[]
    for i in picks:
        qs.append({"question":f"In '{i['what']}', what was the main weakness / how did it happen?",
                   "answer":i["how"],"lesson":i["why"],"incident":i["what"]})
    return qs
CURRICULUM=[("01","Credentials & MFA","01-credentials-mfa.md"),("02","Patching & KEV","02-patching-kev.md"),("03","Supply Chain","03-supply-chain.md"),("04","Web Basics: SQLi/XSS Defense","04-web-basics.md"),("05","Cloud Secrets","05-cloud-secrets.md"),("06","Ransomware & Backup","06-ransomware-backup.md"),("07","Detection & Logs","07-detection-logs.md"),("08","Incident Response","08-incident-response.md")]
def curriculum_list(): return CURRICULUM
def next_module(done=()):
    done={str(d).zfill(2) for d in done}
    for m in CURRICULUM:
        if m[0] not in done: return m
    return None
def daily_lesson(done=()):
    m=next_module(done)
    return f"Module {m[0]}: {m[1]} (curriculum/{m[2]})" if m else "Curriculum complete: incident of the day"
def daily(incidents,date=None):
    if not incidents: return None
    d=date or datetime.date.today()
    return incidents[d.toordinal()%len(incidents)]
def main(argv=None):
    p=argparse.ArgumentParser(description="Learn cyber incidents defensively")
    sub=p.add_subparsers(dest="cmd",required=True)
    sub.add_parser("list"); s=sub.add_parser("search"); s.add_argument("term")
    e=sub.add_parser("explain"); e.add_argument("term")
    q=sub.add_parser("quiz"); q.add_argument("--seed",type=int); q.add_argument("--answers",action="store_true")
    sub.add_parser("daily"); sub.add_parser("curriculum"); nx=sub.add_parser("next"); nx.add_argument("--done",default="")
    sc=sub.add_parser("scan",help="defensive passive scan of your own site (see scan.py)"); sc.add_argument("url"); sc.add_argument("--i-own-or-have-permission",action="store_true"); sc.add_argument("--json",action="store_true")
    a=p.parse_args(argv)
    if a.cmd=="scan":
        import scan as scanner
        args=[a.url]+(["--i-own-or-have-permission"] if a.i_own_or_have_permission else [])+(["--json"] if a.json else [])
        return scanner.main(args)
    inc=parse_incidents()
    if a.cmd=="list":
        for i in inc: print(f"{i['month']} | {i['what']}")
        print(f"Total: {len(inc)}")
    elif a.cmd=="search":
        r=search(inc,a.term)
        for i in r: print(f"{i['month']} | {i['what']} | {i['attack_type']}")
        print(f"Matches: {len(r)}")
    elif a.cmd=="explain":
        r=search(inc,a.term)
        if not r: print("No incident found. Try teach.py search <term>"); return 1
        print(explain(r[0]))
    elif a.cmd=="quiz":
        for n,q in enumerate(quiz(inc,a.seed),1):
            print(f"Q{n}. {q['question']}")
            if a.answers: print(f"Answer: {q['answer']}\nLesson: {q['lesson']}\n")
    elif a.cmd=="curriculum":
        for n,title,f in curriculum_list(): print(f"{n} | {title} | curriculum/{f}")
        print("Playbooks: curriculum/playbooks/ (per tool/attack type defense)")
    elif a.cmd=="next":
        done=[x for x in a.done.split(",") if x.strip()]
        print(daily_lesson(done))
    elif a.cmd=="daily":
        print("Daily lesson follows curriculum order first: "+daily_lesson())
        i=daily(inc); print(explain(i) if i else "No incidents")
    return 0
if __name__=="__main__": sys.exit(main())
