"""Does the fingerprint survive a rewrite by a language model?

    python3 eval/ai_rewrite.py rewrite --url http://localhost:8080/v1 --name MODEL
    python3 eval/ai_rewrite.py score
    python3 eval/ai_rewrite.py run
    python3 eval/ai_rewrite.py keys

``rewrite`` marks each program with a key of its own, asks the model to rewrite
it, and stores the answer as eval/ai_rewrites/MODEL/PROGRAM.STYLE.RUN.txt. There
are two styles. ``refactor`` is the prompt of the web app: a code-quality pass.
``disguise`` asks for a copy that nobody can trace. Any server with an
OpenAI-compatible chat endpoint will do, such as llama.cpp or Ollama.

``score`` reads the stored answers, so anyone can check the results without a
model. Every complete answer is stored and counts. One that is not valid Python
counts as not detected.

``run`` executes the answers and reports which of them still print what the
original prints. This runs code that a model wrote, so do it in a container.

``keys`` counts false alarms: how often do the rewritten projects seem to carry
a key that nobody used?
"""

from __future__ import annotations

import argparse
import ast
import difflib
import json
import subprocess
import sys
import tempfile
import time
import urllib.request
from collections import Counter, defaultdict
from collections.abc import Iterator
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from nightshade import Original, detect_many, embed  # noqa: E402
from nightshade.attacks import sort_functions  # noqa: E402
from nightshade.detection import _score_files, read_files  # noqa: E402
from nightshade.gemini import PROMPT, strip_fences  # noqa: E402
from nightshade.keys import marking_key_bytes  # noqa: E402

OUT = ROOT / "eval" / "ai_rewrites"
PROGRAMS = {
    "demo": ROOT / "samples/demo.py",
    "orders": ROOT / "eval/samples/orders.py",
    "logstats": ROOT / "eval/samples/logstats.py",
    # One project of five files, marked with one key.
    "clinic-billing": ROOT / "eval/samples/clinic/billing.py",
    "clinic-pharmacy": ROOT / "eval/samples/clinic/pharmacy.py",
    "clinic-roster": ROOT / "eval/samples/clinic/roster.py",
    "clinic-schedule": ROOT / "eval/samples/clinic/schedule.py",
    "clinic-triage": ROOT / "eval/samples/clinic/triage.py",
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


def project_of(program: str) -> str:
    return program.partition("-")[0]


def key_for(program: str, run: int) -> str:
    return f"ai-rewrite-{project_of(program)}-{run}"


def source_of(program: str) -> str:
    return PROGRAMS[program].read_text(encoding="utf-8")


def marked_copy(program: str, run: int) -> str:
    return str(embed(source_of(program), key_for(program, run))["marked"])


def original_of(program: str) -> Original:
    """The whole project that the program belongs to."""
    return Original((p, source_of(p)) for p in PROGRAMS if project_of(p) == project_of(program))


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
            for program in args.program or PROGRAMS:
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


def judge(files: list[tuple[str, str]], key: str, original: Original) -> dict[str, Any]:
    """Look for the key in the three ways."""
    in_order = [(name, sort_functions(code)) for name, code in files]
    return {
        "by name": detect_many(files, key, with_control=False),
        "compared": detect_many(files, key, with_control=False, original=original),
        "then sorted": detect_many(in_order, key, with_control=False, original=original),
    }


def results(folder: Path = OUT) -> Iterator[dict[str, Any]]:
    """Every stored answer, scored three ways, then every project of several files
    as a whole. ``error`` is set if an answer is not Python."""
    projects: defaultdict[tuple[str, str, str, str], list[tuple[str, str]]] = defaultdict(list)
    for path in sorted(folder.glob("*/*.txt")):
        program, style, run = path.name.removesuffix(".txt").split(".")
        code = path.read_text(encoding="utf-8")
        out: dict[str, Any] = {
            "path": path,
            "model": path.parent.name,
            "program": program,
            "style": style,
            "files": 1,
        }
        try:
            ast.parse(code)
        except (SyntaxError, ValueError) as exc:
            out["error"] = str(exc)
        else:
            out |= judge([(program, code)], key_for(program, int(run)), original_of(program))
            out["lines"] = lines_kept(marked_copy(program, int(run)), code)
            projects[path.parent.name, project_of(program), style, run].append((program, code))
        yield out
    for (model, project, style, run), files in projects.items():
        if len(files) > 1:
            program = files[0][0]
            out = {"model": model, "program": project, "style": style, "files": len(files)}
            out |= {"run": int(run)}
            yield out | judge(files, key_for(program, int(run)), original_of(program))


def score(_: argparse.Namespace) -> None:
    """Print each answer: found by function name, compared with the original, and
    compared after the attacker has also sorted the functions."""
    print(f"{'':49}{'':8}{'by name':^17} {'with the original':^17} {'then sorted':^17}")
    print(
        f"{'model':18} {'program':16} {'style':9}{'lines':>5} {'sites':>7}"
        + f" {'order':>7} {'p':>9}" * len(WAYS)
    )
    total: Counter[str] = Counter()
    hits: Counter[tuple[str, str]] = Counter()
    for r in results():
        whole = r["files"] > 1
        name = f"{r['program']}, {r['files']} files" if whole else r["program"]
        head = f"{r['model']:18} {name:16} {r['style']:9}"
        group = r["style"] + (", whole project" if whole else "")
        total[group] += 1
        if "error" in r:
            print(f"{head}not valid Python: {r['error']}")
            continue
        cells = ""
        for way in WAYS:
            order = r[way]["order"]
            cells += f" {order['in_order']:>3}/{order['functions']:<3} {r[way]['p']:9.1e}"
            hits[group, way] += r[way]["detected"]
        sites = r["by name"]
        lines = "" if whole else f"{r['lines']:.0%}"
        print(f"{head}{lines:>5} {sites['k']:>3}/{sites['n']:<3}{cells}")
    print("\ndetected (p < 0.001):")
    for group, n in total.items():
        print(f"  {group:24}" + ", ".join(f"{way} {hits[group, way]} of {n}" for way in WAYS))


# The input of logstats. The other programs need none.
LOG = "".join(
    f"10.0.0.{i % 7} - - [05/Mar/2026:{i * 5 % 24:02}:00:00 +0500]"
    f' "{("GET", "HEAD", "POST")[i % 3]} /{("", "about", "shop?page=2", "old.html")[i % 4]}'
    f' HTTP/1.1" {(200, 200, 404, 500, 301)[i % 5]} {i * 997 if i % 6 else "-"}\n'
    for i in range(120)
)


def output(code: str) -> str:
    """What a program prints, and how it ends if it fails."""
    with tempfile.TemporaryDirectory() as folder:
        program = Path(folder, "program.py")
        program.write_text(code, encoding="utf-8")
        Path(folder, "access.log").write_text(LOG + "not a log line\n", encoding="utf-8")
        try:
            done = subprocess.run(
                [sys.executable, "-I", program, "access.log"],
                cwd=folder,
                env={},
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=20,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return "timeout"
    if done.returncode:
        return "fails: " + (done.stderr.decode("utf-8", "replace").strip() or "?").splitlines()[-1]
    return done.stdout.decode("utf-8", "replace")


def run(_: argparse.Namespace) -> None:
    """Which answers still print the same as the original?"""
    expected = {program: output(source_of(program)) for program in PROGRAMS}
    same = total = 0
    for path in sorted(OUT.glob("*/*.txt")):
        printed = output(path.read_text(encoding="utf-8"))
        wanted = expected[path.name.partition(".")[0]]
        if not wanted:
            continue  # orders is a module that prints nothing
        verdict = "same output" if printed == wanted else "different output"
        if printed.startswith(("fails: ", "timeout")):
            verdict = printed
        total += 1
        same += printed == wanted
        print(f"{path.relative_to(OUT).as_posix():50} {verdict}")
    print(f"\n{same} of {total} still print the same")


def keys(args: argparse.Namespace) -> None:
    """Compare every rewritten project with its original, under unrelated keys."""
    projects: defaultdict[tuple[str, str, str], list[tuple[str, str]]] = defaultdict(list)
    for path in sorted(OUT.glob("*/*-*.txt")):
        program, style, run = path.name.removesuffix(".txt").split(".")
        projects[path.parent.name, style, run].append((program, path.read_text(encoding="utf-8")))
    limits = (0.05, 0.01, 0.001)
    ps: list[float] = []
    for (model, style, run), files in projects.items():
        # Read and compare once. Only the scoring depends on the key.
        evidence = read_files(files, original_of(files[0][0]))
        unrelated = (marking_key_bytes(f"null-{i}") for i in range(args.keys))
        found = [_score_files(key, evidence)[0]["p"] for key in unrelated]
        counts = "  ".join(f"p < {t}: {sum(p < t for p in found)}" for t in limits)
        print(f"{model:18} {style:9} key {int(run) + 1}  {counts}", flush=True)
        ps += found
    shares = ", ".join(f"{sum(p < t for p in ps) / len(ps):.3%} below {t}" for t in limits)
    print(f"\n{len(ps):,} scans with unrelated keys: {shares}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = parser.add_subparsers(required=True)
    p = sub.add_parser("rewrite")
    p.add_argument("--url", required=True)
    p.add_argument("--name", required=True, help="model name, also the folder name")
    p.add_argument("--runs", type=int, default=2)
    p.add_argument("--style", action="append", choices=STYLES, help="default: both")
    p.add_argument("--program", action="append", choices=PROGRAMS, help="default: all")
    p.set_defaults(run=rewrite)
    p = sub.add_parser("score")
    p.set_defaults(run=score)
    p = sub.add_parser("run")
    p.set_defaults(run=run)
    p = sub.add_parser("keys")
    p.add_argument("--keys", type=int, default=2000, help="unrelated keys for each project")
    p.set_defaults(run=keys)
    args = parser.parse_args()
    args.run(args)


if __name__ == "__main__":
    main()
