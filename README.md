# ☽ Nightshade-Py: prove it's your code

Nightshade-Py hides a **secret, keyed fingerprint** in Python source code. The marked code **behaves like the original**. Later, anyone holding the key can test suspicious code, such as a copied repository, a "rewritten" project or an AI model's output, and get a **p-value** for whether it came from your code.

The fingerprint sits in two places: in small choices between two spellings of the same thing, and in the order of the functions. It survives formatters (black, ruff), comment and docstring stripping, and renaming of every identifier. If you compare with your original, it also survives most rewrites by a language model: it was found in 9 of 10 files that a model refactored and in 18 of 29 that it was told to disguise. Scanned as a whole, a rewritten project of five files was found 5 of 5 times. [Results](#results-measured-reproducible) has the details, including the failures.

> This rebuilds, in Python and from scratch, the idea behind the team's earlier Java tool [night-shade](https://github.com/Ibrahim-Salman19/night-shade). The focus has moved from obfuscation to **provable provenance**.

## Try it in 60 seconds

1. Open **https://nightshade-py.vercel.app** and click **Run the full demo**. It embeds a fingerprint in the sample program, then runs every attack on it, including a Gemini rewrite (7–14 s).
2. **Protect:** the diff shows the small rewrites (`[]` → `list()`, a swapped if/else, `return` → `return None`). The tiles show how many sites were found and how many were rewritten. The functions change places too. The program's behaviour does not change.
3. **Attack lab:** one row per attack, with the matching sites, the functions in key order, the p-value and a verdict. Reformat, rename and strip each leave 30 of 31 sites and all 14 functions in order (p = 2.1e-14).
4. **Verify:** the detector's verdict for the suspicious code, next to the control: the same code scored under 1,000 wrong keys, whose median should sit near 50%. Use **Send to Verify** in the Attack lab to check any attacked version yourself.

## Why it matters

- Copied code usually loses its comments and license header first. This fingerprint is in the program's structure, so deleting comments, reformatting or renaming does not remove it.
- It gives a number instead of an opinion: a p-value, checked against 1,000 wrong keys on the same code.
- Marking keeps behaviour: with 532 modules of the CPython standard library marked and 7,532 functions moved, CPython's own suite of 40,046 tests shows no difference that marking causes.
- It reports its own weakness: an attacker who knows the scheme can still erase the mark, and [Honest limits](#honest-limits-and-related-work) says how.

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
   mypy gives a name the type of its first assignment in the text. In files with type annotations, an `if`/`else` therefore stays as it is if a swap would change which assignment is the first, and so do methods that share an attribute which neither the class body nor `__init__` sets.
   Functions stay where they are if a decorator, a default value or an annotation could run code that sees the others, if one uses another by name in its signature, if a comment heads the group, or if a tool reads their order, as pytest does with `test_*`.
5. **Detect.** Count the sites whose bit matches the key: `k` out of `n`. Unmarked code matches each site with probability ½ whatever its style, because the key's bits are independent of it. So `p = P(Binomial(n, ½) ≥ k)`. For the order, count the functions that stand after their neighbour as the key says (the Eulerian numbers give the chance of each count). With your original at hand, count the longest run of functions that still stand in the key's order, so one that was moved costs one (the hook length formula gives the chance). Which of the two is used does not depend on the key. Fisher's method combines the two p-values.
6. **Pool a directory correctly.** The same site id occurs in many files (every file has a "first bare `return`") and always gets the same key bit, so repeated ids are not independent evidence. A directory scan counts one majority vote per distinct id. It also tests the best single file, so one copied file in a large project is found, and corrects the p-value for the number of files tried.
7. **Control.** Every detection also scores the same code under up to **1,000 wrong keys**, derived from your key so results are reproducible. The app shows their median, which should sit near 50%, and the share that reach p < 0.05, which should be about 5%. One wrong key is a single coin-flip draw and can land high by luck; a thousand show what chance looks like for that exact code.
8. **Compare with your original.** You still have the source, and `--original src/` puts it to use. Every function in the suspicious code is compared with yours by what it does: the words in its strings, its numbers, the methods and functions it calls. Those that were recognised help with the rest, because they show which new name stands for which old one and which class is which. What is left over is paired as well as possible: a wrong pair only adds noise. A function that was recognised counts for the order even if it has a new name. Its sites are read under the ids they had in your marked copy, wherever the function stands now, and code that somebody added is left out. What is compared never depends on the key, nor on where a function stands, so the p-value stays exact, even if you pass the marked copy as the original. `-v` and the web app list which function was taken for which. In a directory, a file counts towards the total only with its clear matches if they are fewer than half of its functions, so unrelated files do not drown the evidence.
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

- **Behaviour, CPython standard library.** 532 modules of the CPython 3.12.13 library were marked (all but the tests, `idlelib`, `lib2to3` and `turtledemo`; 10,739 sites; 7,532 of 14,156 functions moved), and CPython's own regression suite was run on the plain and the marked copy (`eval/cpython_regression.sh` repeats this). **40,044 of 40,046 tests had the same outcome**, and none failed on only one copy. The two that differed, both named `test_closerange`, were skipped on the marked copy because the test process had no free run of file descriptors. That happens at random: when repeated, they are skipped now and then on the plain copy too. 37 of the 492 test files fail on both copies, mostly because this build of CPython comes without the `_testcapi` module.
- **Behaviour, random programs.** `tests/test_fuzz.py` generates programs from the constructs being rewritten, runs the original and the marked copy, and compares everything they do. The CI run covers 400 programs on each Python version.
- **Typed code.** Marked copies of this package pass `mypy --strict` and the package's own tests. CI repeats this with a new key on every run. mypy was also run on eight typed packages (black, click, mypy itself, packaging, pathspec, platformdirs, pluggy and pytest's `_pytest`), each marked with five keys (`python3 eval/type_check.py`). In the 40 marked copies together it reports **one new error**, in mypy's own tests. Leaving out swapped branches that would change a type costs about 7% of the sites there.
- **stdlib sweep** (`python3 eval/stdlib_sweep.py 80`, log in `eval/results_stdlib.txt`). Across **80 CPython modules (3,037 sites, 1,735 functions moved)**:
  - 0 crashes and 0 equivalence failures;
  - 2,907 sites set (95.7%), and every one survived a full `ast.unparse` reformat;
  - the mark is found in all 64 modules that have functions to order and enough code. After every identifier is renamed, it is still found in 48 of them, and in **all 64 with `--original`**. If the functions are then sorted by name as well, 50 remain with `--original`;
  - unmarked files under 2,000 unrelated keys: 0.03% of single-file tests and one of the 2,000 whole-directory tests reach p < 0.001 (the limit is 0.1%). With a marked copy as the original, 0.03% and none do. Counting repeated ids as independent, as the first version did, gave 8%.
- **Real formatters** (marked `demo.py`, `shlex.py` and `csv.py`; 72 distinct sites, 34 functions to order):

  | After | Sites matched | Functions in order | p |
  |---|---|---|---|
  | not marked | 35/70 | 23/34 | 0.54 |
  | marking only | 69/72 | 34/34 | 8.4e-31 |
  | `black` or `ruff format` | 69/72 | 34/34 | 8.4e-31 |
  | `ruff check --fix --unsafe-fixes` | 61/72 | 34/34 | 3.8e-23 |
  | the same with `--select ALL` | 49/83 | 34/34 | 2.1e-15 |
  | every identifier renamed | 69/72 | 19/35 | 9.6e-16 |
  | the same, with `--original` | 69/72 | 34/34 | 8.4e-31 |

  `--select ALL` turns on every lint rule ruff has, including those that rewrite `dict()`, `return` and `else` after `return`. The sites alone would not pass there (p = 0.06). The order of the functions does.
- **Demo app** (`samples/demo.py`, 31 sites, 14 functions to order): the marked program's output is byte-identical. Reformat and strip leave 30 sites and all functions in order (p = 2.1e-14). Rename does too when the original is given.
- **Rewrites by language models** (`python3 eval/ai_rewrite.py score` repeats the scoring; the answers are in `eval/ai_rewrites/`). Two open models rewrote marked programs: three of 12 to 22 functions, and a project of five files with 83 functions that shares one key. *Refactor* is the prompt of the web app. *Disguise* tells the model to rename everything, restructure the code inside the functions and reword all text, so that nobody can tell where the program came from. Detected means p < 0.001:

  | Model | Task | Lines kept | By name only | With `--original` | With `--original`, after the functions were also sorted |
  |---|---|---|---|---|---|
  | Qwen3-Coder 30B | refactor | 95–99% | 2 of 2 | **2 of 2** | 2 of 2 |
  | Qwen3-Coder 30B | disguise | 31–45% | 4 of 11 | **11 of 11** | 9 of 11 |
  | Gemma 4 26B | refactor | 40–58% | 0 of 8 | **7 of 8** | 0 of 8 |
  | Gemma 4 26B | disguise | 14–28% | 0 of 18 | **7 of 18** | 0 of 18 |

  Each file is scored on its own there. This is the project of five files as a whole, as p-values:

  | Model | Task | By name only | With `--original` | With `--original`, after the functions were also sorted |
  |---|---|---|---|---|
  | Qwen3-Coder 30B | disguise, key 1 | 2.4e-6 | **3.1e-37** | 9.3e-10 |
  | Gemma 4 26B | refactor, key 1 | 0.02 | **1.7e-20** | 0.51 |
  | Gemma 4 26B | disguise, key 1 | 0.40 | **1.7e-4** | 1.00 |
  | Gemma 4 26B | disguise, key 2 | 1.00 | **3.8e-17** | 1.00 |
  | Gemma 4 26B | disguise, key 3 | 0.15 | **5.8e-17** | 0.37 |

  - More code helps. Of the 15 project files that Gemma disguised, 6 are found alone. All three projects are found.
  - Without the original, a rewrite usually hides the mark. Keep your source and pass it.
  - Gemma respells most of the code, so what is found there is mostly the order of the functions. When it disguises a program, it sometimes moves functions too: 47 of 60 were still in order with key 1, and 58 of 61 with the other two. That is why the three p-values differ so much. If somebody sorts the functions as well, nothing is left.
  - The detector was developed while looking at the 14 answers for the three small programs. The 25 for the project had no part in it. They were scored after the detector was finished, and all of them are reported here. In 100,000 scans of the rewritten projects with unrelated keys, 0.03% reach p < 0.001, where chance allows 0.1% (`python3 eval/ai_rewrite.py keys --keys 20000`).
  - Do the rewrites still work? The marked copies print exactly what the originals print. Of the 34 answers for programs that print anything, 20 still do (`python3 eval/ai_rewrite.py run`): 19 of Gemma's 24 and 1 of Qwen's 10. Qwen mostly reworded the printed text, and one of its programs crashes.
  - This is a small test: 39 answers, four programs, no commercial model. A stronger model may leave less.
- **Gemini.** The rewrite in the web app was last measured with the first version, before the order of functions carried a mark: 10 runs with `gemini-3.5-flash` left 15 or 16 of 23 to 24 sites matching, which is **not detected**. It has not been measured since. The app shows what it gets.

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
- `detect --original PATH` and `trace --original PATH` compare the code with your source, marked or not. Use it whenever you have it: it often finds the mark in code that was renamed, reordered or reworked, where detection without it fails. If the copy was marked with `--keep-order`, say so here too.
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
vercel firewall diff      # the rule is only a draft so far
vercel firewall publish   # now it is in force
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
- **Watermark removal.** Attacks that try to remove watermarks exist (e.g. *DeCoMa*, 2025). The mark is built to outlast a rewrite by someone who wants working code, not one by someone who studies this scheme. Normalising every spelling in the table above and shuffling the functions erases it.
- **Scope of the evidence.** Nightshade-Py proves that *code text* carries your fingerprint. Proving that a *model* trained on your code is a harder problem, which needs probes run against the model. That is future work.
- **The key must come first.** A p-value only means something for a key that was fixed before the suspicious code was seen. Anyone can try millions of keys until one happens to match. So publish the commitment, `sha256(key)`, when you mark your code (`nightshade commit` prints it), somewhere with a date others trust.
- **Use a random key.** A short key can be guessed from its commitment. `nightshade keygen` makes a 256-bit one. Keys over 64 bytes are refused for marking, because HMAC would reduce them to the very hash you publish.
- **Behaviour means what the program computes.** Code that inspects itself (its own source text, line numbers, bytecode, or the order of `locals()` and `vars()`) can see the difference. Linters may too: rules such as ruff's `C408` or `RET505` prefer one of the two spellings.

Built at UET Taxila Hack Day 2026. Free to use under the [MIT license](LICENSE).
