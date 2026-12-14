"""Documented rule-based scoring: score = sum of finding points, max 100.
Safe 0-29, Suspicious 30-69, High Risk 70-100. Ads/third-party scripts alone score low by design.

Duplicate-evidence rule: findings that describe the SAME behaviour seen two ways (for example a static
`location.href=` pattern and the same client-side redirect observed in the browser) carry a shared `group`
key. Only the highest-scoring finding of a group counts; the others are listed but add 0 points.
Findings without a group always count in full."""
def classify(score): return "Safe" if score < 30 else "Suspicious" if score < 70 else "High Risk"
def _g(f): return f.get("group") or f.get("grp")
def breakdown(findings):
    """Per-finding view of how the score was built: [{title, points, counted, note}], plus the raw and capped totals."""
    best = {}
    for i, f in enumerate(findings):
        g = _g(f)
        if g and (g not in best or f["points"] > findings[best[g]]["points"]): best[g] = i
    rows = []
    for i, f in enumerate(findings):
        g = _g(f); counted = f["points"] if (not g or best[g] == i) else 0
        note = "" if counted == f["points"] else "same behaviour already counted by a stronger finding"
        rows.append(dict(title=f.get("title", ""), points=f["points"], counted=counted, note=note))
    raw = sum(r["counted"] for r in rows)
    return dict(rows=rows, raw=raw, total=min(100, raw), capped=raw > 100)
def assess(findings):
    score = breakdown(findings)["total"]
    return score, classify(score)
