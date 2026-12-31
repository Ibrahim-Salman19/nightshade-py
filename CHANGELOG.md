# Changelog

## 1.0.0

First release meant for real use. Site ids are unchanged, so code marked with the hackathon build is still detected. The one exception is a test that contains a `u"..."` literal, whose id used to change under formatters.

### Fixed

- **False positives on directories.** `detect` on a directory counted repeated site ids as independent evidence. On unmarked code, about 8% of unrelated keys reached p < 0.001. It now counts each distinct id once and corrects for the number of files tried.
- **Marks lost between Python versions.** Ids were built from `ast.dump`, whose output changed in Python 3.13. About 19% of the sites in code marked on 3.12 could not be recognised on 3.13 and later.
- **Broken async generators.** A bare `return` could become `return None`, which does not compile there. Results are now compiled as well as parsed.
- **Broken type checking.** `Callable[[], int]` could become `Callable[list(), int]`, and typed functions could get a body or a `return` that mypy and pyright reject. Swapping two branches or moving a method could also change which assignment gives a name its type, which made mypy report new errors.
- **Lost or misplaced comments.** Comments inside ternaries and one-element lists, and after `else:`, could be dropped. Comments on `if` and `else` lines now move with their branch.
- **A key leak.** For a key over 64 bytes, the published commitment was the effective HMAC key. Such keys are refused for marking.
- `embed` keeps CRLF line endings, byte order marks, declared encodings, file modes, symbolic links and a missing final newline. Files are replaced in one step.
- `embed --out` copies files it cannot parse, so the output tree is complete. A missing path is an error.
- **Keys written by Windows.** `nightshade keygen > my.key` in Windows PowerShell writes UTF-16, which `--key-file` refused, and a byte order mark in a UTF-8 key file became part of the key. Both are read correctly now. Printing a name that the terminal's encoding lacks no longer crashes.

### Added

- **Function order.** Neighbouring functions are put in an order the key gives, where nothing can notice. That is evidence of its own, beside the spellings. `embed --keep-order` turns it off.
- **One copy per recipient.** `embed --recipient NAME` marks a copy for one recipient, and `trace` finds whose copy leaked.
- **Comparison with the original.** `detect --original PATH` recognises functions that were renamed, moved or reworked, and reads their sites under the ids they had in the marked copy. It lists which function was taken for which.
- The verdict says "too little code to decide" when even a perfect copy could not reach p < 0.001.
- `eval/ai_rewrite.py` measures how the fingerprint survives rewrites by language models. The answers it scored are stored in `eval/ai_rewrites/`. `eval/type_check.py` counts the type errors that marking adds to typed packages.
- `nightshade` command with `keygen`, `commit`, `--key-file`, `--dry-run`, `--json`, `--exclude` and `--exit-code`.
- Python API: `nightshade.embed`, `detect`, `detect_many`, `trace`, `Original`, `equivalent`, `commitment`, `recipient_key`, `generate_key`. Typed.
- Web API: rate limits, a limit on Gemini use, JSON-only requests, a content security policy and generic messages for internal errors.
- Tests for every rewrite, the statistics, the command line, the API and the id format, plus random-program checks and a script that runs CPython's own test suite on a marked standard library. CI on Python 3.10 to 3.14, and on Windows and macOS.
- An MIT license.

### Changed

- Marking is much faster. The largest standard library module takes about 2 s instead of 62 s.
- The API no longer sends `Access-Control-Allow-Origin: *`. Set `NIGHTSHADE_CORS_ORIGIN` to allow one other origin.
- The page's script and styles are separate files.
