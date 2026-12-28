# ☽ Nightshade-Py: prove it's your code

Nightshade-Py hides a **secret, keyed fingerprint** in Python source code. The marked code **behaves like the original**. Later, anyone holding the key can test suspicious code, such as a copied repository, a "rewritten" project or an AI model's output, and get a **p-value** for whether it came from your code.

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
- Marking keeps behaviour: with 532 modules of the CPython standard library marked, CPython's own suite of 40,046 tests shows no difference that marking causes.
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

The key also sets the **order of neighbouring functions**. Where two or more functions stand next to each other in a module or a class and nothing can notice a swap, they are sorted by `HMAC-SHA256(key, class and function name)`. Seven functions can stand in 5,040 orders, so a few of them carry as much evidence as a dozen sites.

1. **Find sites.** Sites are found in a *canonical order*, and each is identified by a rename-proof "shape" hash of its test expression. Flipping one site never moves another. The ids are the same on every Python version from 3.10 to 3.14, so code marked today can be checked years later.
2. **Choose bits with your key.** `bit = HMAC-SHA256(key, site_id)[0] & 1`. Without the key, the bits look like coin flips.
3. **Edit text, not trees.** Each flip edits the original text, so comments, formatting, encoding and line endings stay. After every batch of edits the file is parsed again and its **canonical AST is compared with the original's**, and the result must still compile. Any edit that fails is rolled back.
4. **Leave alone what is not free to change.** A site is skipped if a rewrite would break the program or its tooling: `list` or `dict` rebound by the module, a bare `return` in an async generator, `Callable[[], int]` and other type expressions, stub bodies and `return None` in functions annotated to return a value. Skipped sites are not scored either.
   Functions stay where they are if a decorator, a default value or an annotation could run code that sees the others, if one uses another by name in its signature, if a comment heads the group, or if a tool reads their order, as pytest does with `test_*`.
5. **Detect.** Count the sites whose bit matches the key: `k` out of `n`. Unmarked code matches each site with probability ½ whatever its style, because the key's bits are independent of it. So `p = P(Binomial(n, ½) ≥ k)`. For the order, count the neighbouring pairs that stand as the key says. The chance of each count in a random order is known exactly (the Eulerian numbers). Fisher's method combines the two p-values.
6. **Pool a directory correctly.** The same site id occurs in many files (every file has a "first bare `return`") and always gets the same key bit, so repeated ids are not independent evidence. A directory scan counts one majority vote per distinct id. It also tests the best single file, so one copied file in a large project is found, and corrects the p-value for the number of files tried.
7. **Control.** Every detection also scores the same code under up to **1,000 wrong keys**, derived from your key so results are reproducible. The app shows their median, which should sit near 50%, and the share that reach p < 0.05, which should be about 5%. One wrong key is a single coin-flip draw and can land high by luck; a thousand show what chance looks like for that exact code.
8. **Recognise renamed functions.** Functions are looked up by name, so renaming them would hide their order. But you still have the original. With `--original src/`, every function is compared with yours by what it does: the words in its strings, its numbers, the methods and functions it calls. The matching never sees the key, so the p-value stays exact.
9. **Say when there is too little code.** If even a perfect copy of the mark could not reach p < 0.001, the verdict is *too little code to decide*, not *not detected*.

### One copy per recipient

Give every recipient a copy with a mark of its own, and a leaked copy tells you whose it was:

```bash
nightshade embed src/ --key-file my.key --recipient alice --out for-alice/
nightshade embed src/ --key-file my.key --recipient bob   --out for-bob/
nightshade trace leaked/ --key-file my.key --recipients names.txt
```

Each recipient's key is derived from yours, so there is still one secret to keep. `trace` multiplies the p-value by the number of recipients it tried. Two recipients who compare their copies can see where they differ, and mixing them weakens both marks.

## Results (measured, reproducible)

- **Behaviour, CPython standard library.** 532 modules of the CPython 3.12.13 library were marked (all but the tests, `idlelib`, `lib2to3` and `turtledemo`; 10,856 sites), and CPython's own regression suite was run on the plain and the marked copy (`eval/cpython_regression.sh` repeats this). Two full runs, each with its own key, ran 40,046 tests per copy: **40,041 and 40,042 had the same outcome** on both copies. What differed does not come from marking:
  - Five tests in the first run and three in the second were skipped on the plain copy only, because they depend on free file descriptors and the length of a socket path.
  - `test_ssl`'s `test_wrong_cert_tls13` failed on the marked copy in the second run. It is a timing race: repeated on an idle machine it passes 60 of 60 times on both copies, and under heavy load it fails 16 of 120 times on the plain copy and 12 of 120 on the marked one.

  Another 37 of the 492 test files fail on both copies, mostly because this build of CPython comes without the `_testcapi` module.
- **Behaviour, random programs.** `tests/test_fuzz.py` generates programs from the constructs being rewritten, runs the original and the marked copy, and compares everything they do. The CI run covers 400 programs on each Python version.
- **Typed code.** Marked copies of this package pass `mypy --strict` and the package's own tests. CI repeats this with a new key on every run.
- **stdlib sweep** (`python3 eval/stdlib_sweep.py 80`, log in `eval/results_stdlib.txt`). Across **80 CPython modules (3,063 sites)**:
  - 0 crashes and 0 equivalence failures;
  - **2,930 bits set (95.7%)**, and **every set bit survived** a full `ast.unparse` reformat;
  - false alarms on the unmarked files under 2,000 unrelated keys: 0.045% of single-file tests and 0.05% of whole-directory tests reach p < 0.001 (the limit is 0.1%). Counting repeated ids as independent, as the first version did, gave 8.3%.
- **Real formatters** (marked `demo.py`, `shlex.py` and `csv.py`; 80 sites, 72 distinct):

  | After | Sites matched | p |
  |---|---|---|
  | marking only | 77/80 | 2.6e-17 |
  | `black` or `ruff format` | 77/80 | 2.6e-17 |
  | `ruff check --fix --unsafe-fixes` | 65/80 | 1.5e-9 |
  | the same with `--select ALL` | 59/98 | 0.05, **not detected** |

  The last row turns on every lint rule ruff has, including those that rewrite `dict()`, `return` and `else` after `return`. That is a rewrite, not a format, and it erases the mark.
- **Demo app** (`samples/demo.py`, 31 sites): the marked program's output is byte-identical. Reformat, strip and rename attacks each leave **30/31 bits, p = 1.5e-8**.
- **Gemini rewrite** (`gemini-3.5-flash`, 10 runs local and live, 7–14 s each): the rewrite deletes 7–8 of the 31 sites and leaves **15–16 of 23–24 bits** matching, p between 0.05 and 0.15, so **not detected** (the app's threshold is p < 0.001). The real key still ranks in the top ~10% of 1,000 wrong keys, which is a hint, not proof. An LLM rewrite tends to normalise toward the common spellings (`[]`, a bare `return`), and that erases the key's bits. This is the open problem, and the app measures it rather than claiming otherwise.
- **Control calibration:** on that Gemini output, 2,000 random keys reach p < 0.05 **4.9%** of the time (5% expected), so the p-values mean what they say.

## Run it

The command line tool needs Python 3.10 or newer and nothing else.

```bash
pip install git+https://github.com/Ibrahim-Salman19/nightshade-py

nightshade keygen > my.key                                  # keep this secret and backed up
nightshade embed  src/ --key-file my.key --out marked/      # omit --out to rewrite in place
nightshade detect suspect/ --key-file my.key --original src/ -v
nightshade commit --key-file my.key                         # the hash you can publish
```

- The key can also come from `NIGHTSHADE_KEY`, from standard input (`--key-file -`) or from `--key`, which other users of the machine can see in the process list.
- `embed --keep-order` leaves every function where it is and marks spellings only.
- `embed --dry-run` reports without writing. Files that cannot be parsed are left as they are and named in a warning. `--out` receives the Python files only.
- `detect --original PATH` and `trace --original PATH` recognise functions that were renamed. PATH is your source, marked or not.
- `detect --exit-code` exits with status 1 if the fingerprint is not detected, for use in scripts. Errors exit with status 2.
- `--json` prints a machine-readable report, and `--exclude GLOB` leaves files out.

From Python:

```python
import nightshade

key = nightshade.generate_key()
marked = nightshade.embed(source, key)["marked"]
nightshade.detect(marked, key)["p"]
nightshade.detect_many([("a.py", a), ("b.py", b)], key)["verdict"]
nightshade.detect(renamed, key, original=nightshade.Original([("a.py", source)]))["p"]
nightshade.trace([("a.py", a)], key, ["alice", "bob"])["matches"]
```

### Web app

`public/` is the UI and `api/index.py` is a Python serverless function with the routes `/api/embed`, `/api/detect` and `/api/attack`. The server never executes submitted code, and it does not log or store code or keys. Still, the page sends both to the server, so use the command line tool for keys that matter.

```bash
python3 dev_server.py                                  # http://localhost:8000

vercel env add GEMINI_API_KEY production --sensitive   # optional: enables the Gemini attack
vercel deploy --prod
```

| Variable | Default | Meaning |
|---|---|---|
| `GEMINI_API_KEY` | none | enables the Gemini attack; never sent to the browser |
| `GEMINI_MODEL` | automatic | use only this model |
| `NIGHTSHADE_REQUESTS_PER_MINUTE` | 60 | POST requests per client |
| `NIGHTSHADE_GEMINI_PER_HOUR` | 20 | Gemini rewrites per client |
| `NIGHTSHADE_GEMINI_TOTAL_PER_HOUR` | 200 | Gemini rewrites per server instance |
| `NIGHTSHADE_CORS_ORIGIN` | none | one other origin allowed to call the API |

The built-in limits are kept in memory, and Vercel may run several instances. Set a limit for all of them in the Vercel Firewall, and a spending cap on the Gemini key:

```bash
vercel firewall rules add "Rate limit API" \
  --condition '{"type":"path","op":"pre","value":"/api"}' \
  --action rate_limit --rate-limit-window 60 --rate-limit-requests 60 --rate-limit-keys ip --yes
```

### Development

```bash
pip install -e ".[dev]"
pytest && ruff check . && ruff format --check . && mypy
```

Site ids, function ids and ranks are a storage format. `tests/test_format.py` and `tests/test_order.py` pin them, and a change that breaks those tests would make existing marks unreadable.

## Honest limits and related work

- **Prior art.** Watermarking code with semantics-preserving transformations was proposed in *CodeMark* (FSE 2023). Nightshade-Py's additions are:
  - keyed per-site bits with a closed-form p-value;
  - rename-proof site anchoring;
  - a canonical-AST equivalence check after every edit;
  - in-place text edits that keep comments;
  - a built-in attack lab with Gemini as the adversary.
- **Watermark removal.** Attacks that try to remove watermarks exist (e.g. *DeCoMa*, 2025). A determined rewrite, by a human or an LLM, can erase bits, and a Gemini rewrite currently does (see Results). The Attack Lab measures exactly how many survive instead of claiming immunity. Making sites that an LLM rewrite tends to keep is the next step.
- **Scope of the evidence.** Nightshade-Py proves that *code text* carries your fingerprint. Proving that a *model* trained on your code is a harder problem, which needs probes run against the model. That is future work.
- **The key must come first.** A p-value only means something for a key that was fixed before the suspicious code was seen. Anyone can try millions of keys until one happens to match. So publish the commitment, `sha256(key)`, when you mark your code (`nightshade commit` prints it), somewhere with a date others trust.
- **Use a random key.** A short key can be guessed from its commitment. `nightshade keygen` makes a 256-bit one. Keys over 64 bytes are refused for marking, because HMAC would reduce them to the very hash you publish.
- **Behaviour means what the program computes.** Code that inspects itself (its own source text, line numbers, bytecode, or the order of `locals()` and `vars()`) can see the difference. Linters may too: rules such as ruff's `C408` or `RET505` prefer one of the two spellings.

Built at UET Taxila Hack Day 2026.
