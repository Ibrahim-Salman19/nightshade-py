"""Embed into many stdlib modules; check parse, equivalence, timing, survival of ast.unparse."""
import ast, glob, os, sys, time, random
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from nightshade.watermark import embed, detect

files = sorted(glob.glob(os.path.join(os.path.dirname(os.__file__), "*.py")))
limit = int(sys.argv[1]) if len(sys.argv) > 1 else 60
random.seed(0); random.shuffle(files); files = files[:limit]
tot = dict(files=0, sites=0, set=0, fail=0, noneq=0, surv_k=0, surv_n=0)
fp = []
for f in files:
    src = open(f, encoding="utf-8", errors="replace").read()
    try: ast.parse(src)
    except SyntaxError: continue
    t = time.time()
    try:
        r = embed(src, "uet-2026-demo-key")
    except Exception as e:
        tot["fail"] += 1; print("FAIL", f, type(e).__name__, e); continue
    dt = time.time() - t
    tot["files"] += 1; tot["sites"] += r["n_sites"]; tot["set"] += r["n_set"]
    if not r["equivalent"]: tot["noneq"] += 1; print("NONEQ", f)
    d = detect(ast.unparse(ast.parse(r["marked"])), "uet-2026-demo-key", with_control=False)
    tot["surv_k"] += d["k"]; tot["surv_n"] += d["n"]
    clean = detect(src, "some-other-key", with_control=False); fp.append(clean["p"])
    print(f"{os.path.basename(f):28s} sites={r['n_sites']:4d} set={r['n_set']:4d} t={dt:5.2f}s unparse-k/n={d['k']}/{d['n']} p={d['p']:.1e} cleanp={clean['p']:.2f}")
print(tot)
print("clean files with p<0.001:", sum(p < 1e-3 for p in fp), "of", len(fp), "; p<0.05:", sum(p < 0.05 for p in fp))
