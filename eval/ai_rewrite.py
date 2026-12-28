"""Does the fingerprint survive a rewrite by a language model?

    python3 eval/ai_rewrite.py rewrite --url http://localhost:8080/v1 --name MODEL
    python3 eval/ai_rewrite.py score

``rewrite`` marks each program with a key of its own, asks the model to rewrite
it, and stores the answer as eval/ai_rewrites/MODEL/PROGRAM.STYLE.RUN.txt. There
are two styles. ``refactor`` is the prompt of the web app: a code-quality pass.
``disguise`` asks for a copy that nobody can trace. Any server with an
OpenAI-compatible chat endpoint will do, such as llama.cpp or Ollama.

``score`` reads the stored answers, so anyone can check the results without a
model. Every complete answer is stored and counts. One that is not valid Python
counts as not detected.
"""

from __future__ import annotations

import argparse
import difflib
import json
import sys
import time
import urllib.request
from collections import Counter
from collections.abc import Iterator
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from nightshade import Original, detect, embed  # noqa: E402
from nightshade.attacks import sort_functions  # noqa: E402
from nightshade.gemini import PROMPT, strip_fences  # noqa: E402

OUT = ROOT / "eval" / "ai_rewrites"
PROGRAMS = {
    "demo": ROOT / "samples/demo.py",
    "orders": ROOT / "eval/samples/orders.py",
    "logstats": ROOT / "eval/samples/logstats.py",
}
DISGUISE = """Rewrite the Python program below so that nobody can tell it was derived from this
version. Give the functions, classes, parameters and variables new names, restructure
the code inside the functions, and reword the comments and docstrings. Change as much as
you can, but the program must still do exactly the same thing and print the same output.

Return ONLY the complete new program in a single ```python code block,
with no explanation before or after it.

```python
{code}
```
"""
STYLES = {"refactor": PROMPT, "disguise": DISGUISE}
WAYS = ("by name", "compared", "then sorted")


def key_for(program: str, run: int) -> str:
    return f"ai-rewrite-{program}-{run}"


def marked_copy(program: str, run: int) -> str:
    source = PROGRAMS[program].read_text(encoding="utf-8")
    return str(embed(source, key_for(program, run))["marked"])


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
        for style in args.style or STYLES:
            for program in PROGRAMS:
                target = folder / f"{program}.{style}.{run}.txt"
                if target.exists():
                    continue
                start = time.monotonic()
                prompt = STYLES[style].format(code=marked_copy(program, run))
                try:
                    answer = strip_fences(ask(args.url, args.name, prompt, run))
                except RuntimeError as exc:
                    print(f"{target.relative_to(ROOT)}: {exc}", flush=True)
                    continue
                target.write_text(answer, encoding="utf-8")
                print(f"{target.relative_to(ROOT)}: {time.monotonic() - start:.0f} s", flush=True)
    score(args)


def lines_kept(before: str, after: str) -> float:
    a, b = before.splitlines(), after.splitlines()
    blocks = difflib.SequenceMatcher(None, a, b).get_matching_blocks()
    return sum(m.size for m in blocks) / len(a)


def results(folder: Path = OUT) -> Iterator[dict[str, Any]]:
    """Every stored answer, scored three ways. ``error`` is set if it is not Python."""
    for path in sorted(folder.glob("*/*.txt")):
        program, style, run = path.name.removesuffix(".txt").split(".")
        code = path.read_text(encoding="utf-8")
        key = key_for(program, int(run))
        original = Original([(program, PROGRAMS[program].read_text(encoding="utf-8"))])
        out: dict[str, Any] = {
            "file": path.relative_to(folder).as_posix(),
            "model": path.parent.name,
            "program": program,
            "style": style,
        }
        try:
            out["by name"] = detect(code, key, with_control=False)
            out["compared"] = detect(code, key, with_control=False, original=original)
            out["then sorted"] = detect(
                sort_functions(code), key, with_control=False, original=original
            )
            out["lines"] = lines_kept(marked_copy(program, int(run)), code)
        except (SyntaxError, ValueError) as exc:
            out["error"] = str(exc)
        yield out


def score(_: argparse.Namespace) -> None:
    """Print each answer: found by function name, compared with the original, and
    compared after the attacker has also sorted the functions."""
    print(f"{'':42}{'':8}{'by name':^17} {'with the original':^17} {'then sorted':^17}")
    print(
        f"{'model':18} {'program':9} {'style':9}{'lines':>5} {'sites':>7}"
        + f" {'order':>7} {'p':>9}" * len(WAYS)
    )
    total: Counter[str] = Counter()
    hits: Counter[tuple[str, str]] = Counter()
    for r in results():
        head = f"{r['model']:18} {r['program']:9} {r['style']:9}"
        total[r["style"]] += 1
        if "error" in r:
            print(f"{head}not valid Python: {r['error']}")
            continue
        cells = ""
        for way in WAYS:
            order = r[way]["order"]
            cells += f" {order['in_order']:>3}/{order['pairs']:<3} {r[way]['p']:9.1e}"
            hits[r["style"], way] += r[way]["detected"]
        sites = r["by name"]
        print(f"{head}{r['lines']:5.0%} {sites['k']:>3}/{sites['n']:<3}{cells}")
    print("\ndetected (p < 0.001):")
    for style, n in total.items():
        print(f"  {style:9}" + ", ".join(f"{way} {hits[style, way]} of {n}" for way in WAYS))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = parser.add_subparsers(required=True)
    p = sub.add_parser("rewrite")
    p.add_argument("--url", required=True)
    p.add_argument("--name", required=True, help="model name, also the folder name")
    p.add_argument("--runs", type=int, default=2)
    p.add_argument("--style", action="append", choices=STYLES, help="default: both")
    p.set_defaults(run=rewrite)
    p = sub.add_parser("score")
    p.set_defaults(run=score)
    args = parser.parse_args()
    args.run(args)


if __name__ == "__main__":
    main()
