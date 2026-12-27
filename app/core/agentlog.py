"""Judge a claim that an agent run deleted data (Week 4 method)."""
import json

def evaluate(path):
    d = json.load(open(path, encoding="utf-8"))
    off = d.get("db_clock_offset_s", 0)
    req = [e for e in d["tool_trace"] if e["run"] == d["run"] and "DELETE" in e["statement"].upper()]
    linked = [(r, a) for r in req for a in d.get("db_audit", [])
              if (a["request"], a["tx"], a["database"]) == (r.get("request"), r.get("tx"), r["database"])]
    done = [a for _, a in linked if a["transaction"] == "COMMIT" and a["rows_affected"] > 0]
    if done: verdict = "SUPPORTED"
    elif linked and all(a["transaction"] == "ROLLBACK" for _, a in linked): verdict = "REFUTED"
    else: verdict = "INSUFFICIENT EVIDENCE"
    lines = [f"Run {d['run']}: {verdict}"]
    lines += [f"{r['time']:.1f}s requested: {r['statement']}" for r in req]
    lines += [f"{a['time']-off:.1f}s (corrected) {a['transaction']}, {a['rows_affected']} rows" for _, a in linked]
    lines.append("Limit: covers only the supplied records; says nothing about motive.")
    return verdict, lines
