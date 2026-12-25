#!/usr/bin/env python3
"""Minimal MCP stdio server (JSON-RPC 2.0, newline-delimited). Stdlib only.
Tools: search_incident, explain_incident, quiz, daily_lesson. Defensive only."""
import json, sys
from teach import parse_incidents, search, explain, quiz, daily
TOOLS=[
 {"name":"search_incident","description":"Search incidents by keyword","inputSchema":{"type":"object","properties":{"term":{"type":"string"}},"required":["term"]}},
 {"name":"explain_incident","description":"Explain one incident defensively, simply","inputSchema":{"type":"object","properties":{"term":{"type":"string"}},"required":["term"]}},
 {"name":"quiz","description":"Get quiz questions from incidents","inputSchema":{"type":"object","properties":{"seed":{"type":"integer"}}}},
 {"name":"daily_lesson","description":"Today's defensive lesson","inputSchema":{"type":"object","properties":{}}},
]
def call_tool(name,args):
    inc=parse_incidents()
    if name=="search_incident":
        r=search(inc,args.get("term","")); return "\n".join(f"{i['month']} | {i['what']} | {i['attack_type']}" for i in r) or "No matches"
    if name=="explain_incident":
        r=search(inc,args.get("term","")); return explain(r[0]) if r else "No incident found"
    if name=="quiz":
        return "\n\n".join(f"Q{n}. {q['question']}\nAnswer: {q['answer']}\nLesson: {q['lesson']}" for n,q in enumerate(quiz(inc,args.get("seed")),1))
    if name=="daily_lesson":
        i=daily(inc); return explain(i) if i else "No incidents"
    raise ValueError(f"unknown tool {name}")
def handle(req):
    method=req.get("method"); rid=req.get("id")
    if method=="initialize":
        result={"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"cyber-incidents-teacher","version":"1.0.0"}}
    elif method=="tools/list": result={"tools":TOOLS}
    elif method=="tools/call":
        p=req.get("params",{})
        try: result={"content":[{"type":"text","text":call_tool(p.get("name"),p.get("arguments",{}))}]}
        except Exception as e: result={"content":[{"type":"text","text":str(e)}],"isError":True}
    elif method and method.startswith("notifications/"): return None
    else:
        return {"jsonrpc":"2.0","id":rid,"error":{"code":-32601,"message":"method not found"}}
    return {"jsonrpc":"2.0","id":rid,"result":result}
def main():
    for line in sys.stdin:
        line=line.strip()
        if not line: continue
        try: resp=handle(json.loads(line))
        except Exception as e: resp={"jsonrpc":"2.0","id":None,"error":{"code":-32700,"message":str(e)}}
        if resp is not None: print(json.dumps(resp),flush=True)
if __name__=="__main__": main()
