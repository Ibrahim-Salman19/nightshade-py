# ☽ Nightshade-Py: prove it's your code

Nightshade-Py hides a **secret, keyed fingerprint** in Python source code. The marked code **runs exactly like the original**. Later, anyone holding the key can test suspicious code, such as a copied repository, a "rewritten" project or an AI model's output, and get a **p-value** for whether it came from your code.

The fingerprint survives formatters (black, ruff), comment and docstring stripping, and renaming of every identifier, because it lives in the program's syntax tree, not in whitespace or names. Gemini plays the attacker: it rewrites your marked code, and the app measures how much of the fingerprint is left. Today a full Gemini rewrite removes most of it, and the app shows that rather than hiding it.

> This rebuilds, in Python and from scratch, the idea behind the team's earlier Java tool [night-shade](https://github.com/Ibrahim-Salman19/night-shade). The focus has moved from obfuscation to **provable provenance**.

## Try it in 60 seconds

1. Open **https://nightshade-py.vercel.app** and click **Run the full demo**. It embeds a fingerprint in the sample program, then runs every attack on it, including a Gemini rewrite (7–14 s).
2. **Protect:** the diff shows the small rewrites (`[]` → `list()`, a swapped if/else, `return` → `return None`). The tiles show how many sites were found and how many were rewritten. The program's behaviour does not change.
3. **Attack lab:** one row per attack, with `k` of `n` bits matching, the p-value and a verdict. Reformat, rename and strip each leave 30/31 bits (p = 1.5e-8). The Gemini row is expected to say *not detected*; see Results.
4. **Verify:** the detector's verdict for the suspicious code, next to the control: the same code scored under 1,000 wrong keys, whose median should sit near 50%. Use **Send to Verify** in the Attack lab to check any attacked version yourself.

## Why it matters

- Copied code usually loses its comments and license header first. This fingerprint is in the program's structure, so deleting comments, reformatting or renaming does not remove it.
- It gives a number instead of an opinion: a p-value, checked against 1,000 wrong keys on the same code.
- Marking is safe to ship: across 80 CPython modules there were 0 crashes and 0 equivalence failures.
- It reports its own weakness: an LLM rewrite erases most of the fingerprint today, and the app shows that result rather than hiding it.

## How it works

Python often has two spellings that compile to the same program. Each such place is a **site**, and each site carries one bit:

| Site | Bit 0 | Bit 1 |
|---|---|---|
| empty containers | `x = []`, `{}` | `x = list()`, `dict()` |
| if/else order | `if c: A else: B` | `if not c: B else: A` (or `in` ↔ `not in`, `is` ↔ `is not`) |
| else after early exit | `if c: return a` then `rest` | `if c: return a` / `else: rest` |
| ternary order | `a if c else b` | `b if not c else a` |
| literal in `for` / `in` | `[1, 2, 3]` | `(1, 2, 3)` |
| bare return | `return` | `return None` |
| empty body | `pass` | `...` |

1. **Find sites.** Sites are found in a *canonical order*, and each is identified by a rename-proof "shape" hash of its test expression. Flipping one site never moves another.
2. **Choose bits with your key.** `bit = HMAC-SHA256(key, site_id)[0] & 1`. Without the key, the bits look like coin flips.
3. **Edit text, not trees.** Each flip edits the original text, so comments and formatting stay. After every batch of edits the file is parsed again and its **canonical AST is compared with the original's**. Any edit that would change the program is rolled back. Builtins are only touched when the module never rebinds `list` or `dict` and has no star import.
4. **Detect.** Count the sites whose bit matches the key: `k` out of `n`. Unmarked code matches each site with probability ½ whatever its style, because the key's bits are independent of it. So `p = P(Binomial(n, ½) ≥ k)`. Detection over a directory pools every file, so evidence grows with repository size.
5. **Control.** Every detection also scores the same code under **1,000 wrong keys**, derived from your key so results are reproducible. The app shows their median, which should sit near 50%, and the share that reach p < 0.05, which should be about 5%. One wrong key is a single coin-flip draw and can land high by luck; a thousand show what chance looks like for that exact code.

## Results (measured, reproducible)

- **Behaviour:** `python3 tests/test_watermark.py` fingerprints CPython's own `textwrap` and `shlex` modules and imports the marked copy next to the original. On **2,000 random `textwrap` inputs and 6,000 `shlex` calls**, the outputs are identical.
- **stdlib sweep** (`python3 eval/stdlib_sweep.py 80`, log in `eval/results_stdlib.txt`). Across **80 CPython modules (2,927 sites)**:
  - 0 crashes and 0 equivalence failures;
  - **2,800 bits set (95.7%)**, and **every set bit survived** a full `ast.unparse` reformat;
  - unmarked files tested with a wrong key: **0 of 80 reach p < 0.001** and 2 of 80 reach p < 0.05, about what chance predicts (4 expected).
- **Real formatters** (marked `demo.py`, `shlex.py` and `csv.py`; 81 sites). After **black** or **ruff format**: 78/81 matched, the same as before formatting, p = 3.7e-20. After an aggressive `ruff check --fix --unsafe-fixes`: 66/81 (81.5%), p = 4.3e-9, still very strong evidence.
- **Demo app** (`samples/demo.py`, 31 sites): the marked program's output is byte-identical. Reformat, strip and rename attacks each leave **30/31 bits, p = 1.5e-8**.
- **Gemini rewrite** (`gemini-3.5-flash`, 10 runs local and live, 7–14 s each): the rewrite deletes 7–8 of the 31 sites and leaves **15–16 of 23–24 bits** matching, p between 0.05 and 0.15, so **not detected** (the app's threshold is p < 0.001). The real key still ranks in the top ~10% of 1,000 wrong keys, which is a hint, not proof. An LLM rewrite tends to normalise toward the common spellings (`[]`, a bare `return`), and that erases the key's bits. This is the open problem, and the app measures it rather than claiming otherwise.
- **Control calibration:** on that Gemini output, 2,000 random keys reach p < 0.05 **4.9%** of the time (5% expected), so the p-values mean what they say.

## Run it

```bash
# CLI (stdlib only)
python3 -m nightshade embed  src/ --key "$NIGHTSHADE_KEY" --out marked/
python3 -m nightshade detect suspect/ --key "$NIGHTSHADE_KEY" -v

# tests
python3 tests/test_watermark.py

# web app locally
python3 dev_server.py          # http://localhost:8000
# live: https://nightshade-py.vercel.app
```

**Web app / Vercel.** `public/index.html` is the UI. `api/index.py` is a Python serverless function with routes `/api/embed`, `/api/detect` and `/api/attack`. The Gemini attack reads `GEMINI_API_KEY` from Vercel's environment and never from the browser:

```bash
vercel env add GEMINI_API_KEY production --sensitive   # paste the key when prompted
vercel deploy --prod
```

The server never executes submitted code. It only parses it.

## Honest limits and related work

- **Prior art.** Watermarking code with semantics-preserving transformations was proposed in *CodeMark* (FSE 2023). Nightshade-Py's additions are:
  - keyed per-site bits with a closed-form p-value;
  - rename-proof site anchoring;
  - a canonical-AST equivalence check after every edit;
  - in-place text edits that keep comments;
  - a built-in attack lab with Gemini as the adversary.
- **Watermark removal.** Attacks that try to remove watermarks exist (e.g. *DeCoMa*, 2025). A determined rewrite, by a human or an LLM, can erase bits, and a Gemini rewrite currently does (see Results). The Attack Lab measures exactly how many survive instead of claiming immunity. Making sites that an LLM rewrite tends to keep is the next step.
- **Scope of the evidence.** Nightshade-Py proves that *code text* carries your fingerprint. Proving that a *model* trained on your code is a harder problem, which needs probes run against the model. That is future work.
- **Keep the key secret.** To show you had the key first, publish `sha256(key)` (a commitment) in your repo when you mark it.

Built at UET Taxila Hack Day 2026.
