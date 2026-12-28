"""Does the fingerprint survive a rewrite by a language model?

    python3 eval/ai_rewrite.py rewrite --url http://localhost:8080/v1 --name MODEL [--runs 2]
    python3 eval/ai_rewrite.py score

``rewrite`` marks each source with a key of its own, asks the model to refactor
it with the prompt the web app uses, and stores the answer under
eval/ai_rewrites/MODEL/. Any server with an OpenAI-compatible chat endpoint will
do, such as llama.cpp or Ollama. ``score`` reads the stored answers, so anyone
can check the results without a model.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from nightshade import detect, embed  # noqa: E402
from nightshade.gemini import PROMPT, strip_fences  # noqa: E402

OUT = ROOT / "eval" / "ai_rewrites"
SOURCES = ("samples/demo.py", "eval/samples/orders.py", "eval/samples/logstats.py")


def key_for(source: str, run: int) -> str:
    return f"ai-rewrite-{Path(source).stem}-{run}"


def ask(url: str, model: str, prompt: str, seed: int) -> str:
    body = {
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
        "temperature": 0.7,
        "seed": seed,
        "max_tokens": 6000,
        "stream": True,
    }
    request = urllib.request.Request(
        url.rstrip("/") + "/chat/completions",
        json.dumps(body).encode(),
        {"Content-Type": "application/json"},
    )
    parts: list[str] = []
    finish = None
    start = time.monotonic()
    with urllib.request.urlopen(request, timeout=1800) as response:
        for line in response:
            data = line.decode("utf-8").strip().removeprefix("data: ")
            if not data.startswith("{"):
                continue
            choice = json.loads(data)["choices"][0]
            parts.append(choice["delta"].get("content") or "")
            finish = choice.get("finish_reason") or finish
            if len(parts) % 200 == 0:
                print(f"  {len(parts)} pieces, {time.monotonic() - start:.0f} s", flush=True)
    if finish != "stop":
        raise RuntimeError(f"the answer is incomplete (finish reason: {finish})")
    return "".join(parts)


def rewrite(args: argparse.Namespace) -> None:
    folder = OUT / args.name
    folder.mkdir(parents=True, exist_ok=True)
    for run in range(args.runs):
        for source in SOURCES:
            target = folder / f"{Path(source).stem}.{run}.txt"
            if target.exists():
                continue
            marked = embed((ROOT / source).read_text(encoding="utf-8"), key_for(source, run))
            start = time.monotonic()
            try:
                answer = ask(args.url, args.name, PROMPT.format(code=marked["marked"]), run)
            except RuntimeError as exc:
                print(f"{target.relative_to(ROOT)}: {exc}", flush=True)
                continue
            target.write_text(strip_fences(answer), encoding="utf-8")
            print(f"{target.relative_to(ROOT)}: {time.monotonic() - start:.0f} s", flush=True)
    score(args)


def score(_: argparse.Namespace) -> None:
    print(f"{'model':28} {'source':12} {'sites':>7} {'p':>8} {'order':>7} {'p':>8} {'both':>8}")
    found = total = 0
    for path in sorted(OUT.glob("*/*.txt")):
        stem, run = path.name.removesuffix(".txt").rsplit(".", 1)
        head = f"{path.parent.name:28} {stem + ' ' + run:12}"
        try:
            r = detect(path.read_text(encoding="utf-8"), key_for(stem, int(run)))
        except SyntaxError as exc:
            print(f"{head} does not parse: {exc}")
            continue
        o = r["order"]
        total += 1
        found += r["detected"]
        print(
            f"{head} {r['k']:>3}/{r['n']:<3} {r['site_p']:8.1e} {o['in_order']:>3}/{o['pairs']:<3} "
            f"{o['p']:8.1e} {r['p']:8.1e} {'detected' if r['detected'] else 'NOT DETECTED'}"
        )
    print(f"\n{found} of {total} rewrites still detected at p < 0.001")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = parser.add_subparsers(required=True)
    p = sub.add_parser("rewrite")
    p.add_argument("--url", required=True)
    p.add_argument("--name", required=True, help="model name, also the folder name")
    p.add_argument("--runs", type=int, default=2)
    p.set_defaults(run=rewrite)
    p = sub.add_parser("score")
    p.set_defaults(run=score)
    args = parser.parse_args()
    args.run(args)


if __name__ == "__main__":
    main()
