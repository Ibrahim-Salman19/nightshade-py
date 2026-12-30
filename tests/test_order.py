"""The order of functions as a second carrier of the mark."""

import ast
import hashlib
import itertools
import math
import random

import pytest

from nightshade import Original, detect, detect_many, embed, equivalent, stats
from nightshade.attacks import sort_functions
from nightshade.order import (
    canonical_program,
    distinct,
    fixed_name,
    rank,
    reorder,
    sequences,
)
from nightshade.stats import (
    LONGEST_RUN,
    MAX_SEQUENCE,
    NEIGHBOURS,
    _order_bound,
    expected_run,
    fisher,
    longest_run,
    order_pvalue,
)
from nightshade.text import Text

KEYS = [f"key-{i}" for i in range(40)]


def names(src):
    """Function names per region, as written."""
    tree = ast.parse(src)
    return [[i.split("|")[2] for i in seq] for seq in sequences(tree, Text(src, tree))]


def runs(src):
    space = {}
    exec(compile(src, "<test>", "exec"), space)
    return space


def functions(*bodies):
    return "\n\n".join(bodies) + "\n"


PLAIN = "".join(f"def f{i}():\n    return {i}\n\n\n" for i in range(8))


# --------------------------------------------------------------------------- #
# embedding and detection
# --------------------------------------------------------------------------- #
def test_order_follows_the_key_and_is_detected():
    r = embed(PLAIN, "k")
    assert r["equivalent"]
    assert r["order"]["functions"] == r["order"]["in_order"] == 8
    assert r["order"]["p"] == pytest.approx(1 / math.factorial(8))
    order = [f"order||{n}" for n in names(r["marked"])[0]]
    assert order == sorted(order, key=lambda fid: rank(b"k", fid))
    d = detect(r["marked"], "k")
    assert d["n"] == 0
    assert d["order"]["in_order"] == 8
    assert d["detected"]
    assert not detect(r["marked"], "other")["detected"]


def test_marking_twice_changes_nothing():
    once = embed(PLAIN, "k")["marked"]
    again = embed(once, "k")
    assert again["marked"] == once
    assert again["order"]["moved"] == 0


def test_order_can_be_left_alone():
    with open("samples/demo.py", encoding="utf-8") as fh:
        demo = fh.read()
    r = embed(demo, "k", reorder=False)
    assert names(r["marked"]) == names(demo)
    assert r["order"]["moved"] == 0
    assert detect(r["marked"], "k")["detected"]


def test_the_mark_survives_losing_every_spelling():
    # What a language model does: it writes its own spellings and keeps the functions.
    with open("eval/samples/orders.py", encoding="utf-8") as fh:
        marked = embed(fh.read(), "k")["marked"]
    rewritten = embed(marked, "somebody else", reorder=False)["marked"]
    d = detect(rewritten, "k")
    assert d["site_p"] > 0.01
    assert d["detected"]


def test_sorting_removes_the_order_but_not_the_spelling():
    marked = embed(PLAIN + "def g(a):\n    x = []\n    return\n", "k")["marked"]
    attacked = sort_functions(marked)
    assert names(attacked) == [sorted(names(marked)[0])]
    d = detect(attacked, "k")
    assert d["order"]["p"] > 1e-3
    assert d["k"] == d["n"] == 2


def test_function_ids_are_a_storage_format():
    # See test_format.py. These values must never change.
    src = "def a(): pass\ndef b(): pass\nclass C:\n    def a(self): pass\n    def b(self): pass\n"
    tree = ast.parse(src)
    assert sequences(tree, Text(src, tree)) == [
        ["order||a", "order||b"],
        ["order|C|a", "order|C|b"],
    ]
    assert rank(b"k", "order|C|a").hex()[:16] == "2f159921bf45b3c0"
    with open("eval/samples/orders.py", encoding="utf-8") as fh:
        marked = embed(fh.read(), "k")["marked"]
    digest = hashlib.sha256(repr(names(marked)).encode()).hexdigest()
    assert digest[:16] == "3ae9354edd6940f3"


# --------------------------------------------------------------------------- #
# what stays where it is
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    "name", ["test_x", "testX", "main", "__init__", "p_expr", "t_NUMBER", "Test"]
)
def test_names_that_rely_on_their_place(name):
    assert fixed_name(name)


def test_ordinary_names_are_free():
    assert not any(map(fixed_name, ["run", "_test", "mainframe", "parse", "protest", "__private"]))


STAYS = {
    "a default uses a neighbour": functions(
        "def a(): return 1",
        "def g(): return 2",
        "def b(): return 3",
        "def f(x=g): return x()",
        "def c(): return 4",
    ),
    "a method hides a builtin used in an annotation": (
        "class Q:\n"
        "    def first(self) -> list[int]: return [1]\n"
        "    def second(self): return 2\n"
        "    def list(self): return 3\n"
        "    def third(self): return 4\n"
        "    def fourth(self): return 5\n"
    ),
    "property setters": (
        "class P:\n"
        "    @property\n"
        "    def x(self): return 1\n"
        "    @x.setter\n"
        "    def x(self, v): pass\n"
        "    def a(self): return 2\n"
        "    def b(self): return 3\n"
        "    @property\n"
        "    def y(self): return 4\n"
        "    @y.setter\n"
        "    def set_y(self, v): pass\n"
    ),
    "decorators that register": (
        "seen = []\n"
        "def reg(f):\n    seen.append(f.__name__)\n    return f\n"
        "@reg\ndef a(): pass\n"
        "@reg\ndef b(): pass\n"
        "@reg\ndef c(): pass\n"
        "assert seen == ['a', 'b', 'c']\n"
    ),
    "defaults with side effects": (
        "log = []\n"
        "def a(x=log.append(1)): pass\n"
        "def b(x=log.append(2)): pass\n"
        "def c(x=log.append(3)): pass\n"
        "assert log == [1, 2, 3]\n"
    ),
    "a second definition replaces the first": (
        "def a(): return 1\ndef b(): return 2\ndef a(): return 3\ndef c(): return 4\n"
        "assert a() == 3\n"
    ),
    "a metaclass that reads the order": (
        "class M(type):\n"
        "    def __new__(m, name, bases, d):\n"
        "        d['order'] = [k for k in d if k[0] != '_']\n"
        "        return type.__new__(m, name, bases, d)\n"
        "class C(metaclass=M):\n"
        "    def a(self): pass\n"
        "    def b(self): pass\n"
        "    def c(self): pass\n"
        "assert C.order == ['a', 'b', 'c']\n"
    ),
    "statements between functions": (
        "def a(): return 1\nx = a()\ndef b(): return 2\ny = b()\ndef c(): return x + y\nz = c()\n"
    ),
}


@pytest.mark.parametrize("src", STAYS.values(), ids=STAYS)
def test_code_that_relies_on_order_still_runs(src):
    runs(src)
    for key in KEYS:
        r = embed(src, key)
        assert r["equivalent"]
        runs(r["marked"])


def test_equivalence_notices_an_unsafe_move():
    assert equivalent("def a(): pass\ndef b(): pass\n", "def b(): pass\ndef a(): pass\n")
    assert not equivalent("def a(): pass\nx = 1\n", "x = 1\ndef a(): pass\n")
    assert not equivalent(
        "def g(): pass\ndef f(x=g): pass\ndef h(): pass\n",
        "def f(x=g): pass\ndef g(): pass\ndef h(): pass\n",
    )


# --------------------------------------------------------------------------- #
# text
# --------------------------------------------------------------------------- #
def test_comments_and_decorators_travel_with_their_function():
    src = (
        "import functools\n\n\n"
        "# about a\ndef a():\n    return 1  # one\n    # end of a\n\n\n"
        "# about b\n@functools.lru_cache(maxsize=None)\ndef b():\n    return 2\n\n\n"
        "def c():\n    return 3\n"
    )
    for key in KEYS:
        marked = embed(src, key)["marked"]
        assert "# about a\ndef a():\n    return 1  # one\n    # end of a\n" in marked
        assert "# about b\n@functools.lru_cache(maxsize=None)\ndef b():\n" in marked
        assert sorted(marked.splitlines()) == sorted(src.splitlines())


def test_functions_stay_under_their_heading():
    src = (
        "# ---- reading ----\n\n"
        "def read_a(): pass\n\ndef read_b(): pass\n\ndef read_c(): pass\n\n"
        "# ---- writing ----\n\n"
        "def write_a(): pass\n\ndef write_b(): pass\n\ndef write_c(): pass\n"
    )
    for key in KEYS:
        top, bottom = embed(src, key)["marked"].split("# ---- writing ----")
        assert top.count("def read_") == 3
        assert bottom.count("def write_") == 3


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
@pytest.mark.parametrize("tail", ["", "\n"])
def test_line_ends_are_kept(newline, tail):
    src = PLAIN.rstrip("\n").replace("\n", newline) + tail.replace("\n", newline)
    for key in KEYS:
        marked = embed(src, key)["marked"]
        assert marked.count(newline) == src.count(newline)
        assert marked.endswith(newline) == src.endswith(newline)
        assert runs(marked)["f3"]() == 3


# --------------------------------------------------------------------------- #
# statistics
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("count", [NEIGHBOURS, LONGEST_RUN], ids=["neighbours", "run"])
@pytest.mark.parametrize("sizes", [[2], [5], [3, 4], [2, 2, 5]])
def test_order_p_value_matches_brute_force(sizes, count):
    counts = [1]
    for size in sizes:
        law = [0] * size
        for perm in itertools.permutations(range(size)):
            law[count.of(perm) - 1] += 1
        counts = [
            sum(counts[i] * law[t - i] for i in range(len(counts)) if 0 <= t - i < size)
            for t in range(len(counts) + size - 1)
        ]
    total = sum(counts)
    for t in range(len(counts)):
        got = order_pvalue(t + len(sizes), sizes, count)  # a sequence counts at least one
        assert got == pytest.approx(sum(counts[t:]) / total)


def test_longest_run():
    def by_hand(ranks):
        return max(
            len(c)
            for r in range(len(ranks) + 1)
            for c in itertools.combinations(ranks, r)
            if list(c) == sorted(c)
        )

    assert longest_run([]) == 0
    for perm in itertools.permutations(range(6)):
        assert longest_run(perm) == by_hand(perm)


def test_one_moved_function_costs_one():
    in_place = list(range(12))
    for a, b in itertools.permutations(range(12), 2):
        ranks = in_place[:a] + in_place[a + 1 :]
        ranks.insert(b, a)
        assert longest_run(ranks) == 11
    assert order_pvalue(12, [12], LONGEST_RUN) == pytest.approx(1 / math.factorial(12))
    assert order_pvalue(11, [12], LONGEST_RUN) == pytest.approx((11**2 + 1) / math.factorial(12))


def test_groups_that_run_together_cost_one():
    # The comment keeps two groups apart, and each is sorted on its own. A copy
    # without comments shows one long group.
    source = "".join(
        f"def f{i}():\n    return {i}\n\n\n" + ("# more\n\n\n" if i == 9 else "") for i in range(20)
    )
    tree = ast.parse(source)
    assert [len(s) for s in sequences(tree, Text(source, tree))] == [10, 10]
    original = Original([("a.py", source)])
    for key in KEYS[:10]:
        bare = ast.unparse(ast.parse(embed(source, key)["marked"]))
        by_name, compared = detect(bare, key), detect(bare, key, original=original)
        assert by_name["order"]["in_order"] >= 19
        assert compared["order"]["in_order"] == by_name["order"]["functions"] == 20
        assert by_name["detected"]
        assert compared["detected"]


def test_long_sequences_and_large_trees_never_overstate_the_evidence():
    exact = stats._run_law(30)
    stats._run_law.cache_clear()
    try:
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(stats, "_EXACT_SEQUENCE", 0)
            cautious = stats._run_law(30)
    finally:
        stats._run_law.cache_clear()
    assert sum(exact) == sum(cautious) == math.factorial(30)
    assert min(cautious) >= 0
    for k in range(31):
        assert sum(exact[k:]) <= sum(cautious[k:])
    sizes = [20] * 15
    for t in range(110, 301, 10):
        for count in (NEIGHBOURS, LONGEST_RUN):
            exact_p = order_pvalue(t, sizes, count)
            assert exact_p <= _order_bound(300 - t, sizes, count) <= 1.0
    for count, chance in ((NEIGHBOURS, 15_500), (LONGEST_RUN, 8_500)):
        assert order_pvalue(29_000, [30] * 1000, count) == pytest.approx(0, abs=1e-300)
        assert order_pvalue(chance, [30] * 1000, count) > 0.01


def test_the_expected_run_is_about_right():
    rng = random.Random(1)
    for n in (2, 9, 40, 41, 200):
        found = [longest_run(rng.sample(range(n), n)) for _ in range(2000)]
        assert expected_run(n) == pytest.approx(sum(found) / 2000, abs=0.15)


def test_fisher():
    assert fisher(1.0, 1.0) == 1.0
    assert fisher(0.5, 0.5) == pytest.approx(0.25 * (1 - math.log(0.25)))
    assert 0 <= fisher(0.0, 0.5) <= 1e-300


def test_unrelated_code_is_called_marked_no_more_often_than_chance_allows():
    files = []
    for name in ("samples/demo.py", "eval/samples/orders.py", "eval/samples/logstats.py"):
        with open(name, encoding="utf-8") as fh:
            files.append((name, fh.read()))
    for r in [detect_many(files, "k"), *(detect(code, "k") for _, code in files)]:
        assert r["control"]["keys"] == 1000
        assert r["control"]["frac_p05"] <= 0.07
        assert not r["detected"]


def test_a_long_run_of_functions_is_cut_into_parts():
    src = "".join(f"def f{i}(): pass\n" for i in range(MAX_SEQUENCE + 50))
    assert [len(n) for n in names(src)] == [MAX_SEQUENCE, 50]
    assert embed(src, "k")["order"]["p"] < 1e-100


def test_shared_functions_count_once_in_a_tree():
    marked = embed(PLAIN, "k")["marked"]
    r = detect_many([(f"copy{i}.py", marked) for i in range(5)], "k")
    assert r["order"]["functions"] == 8
    assert distinct([[["a", "b", "c"]], [["b", "a", "d", "e"]]]) == [["b", "a", "d", "e"]]


# --------------------------------------------------------------------------- #
# random programs
# --------------------------------------------------------------------------- #
def random_module(seed):
    r = random.Random(seed)
    pool = ["a", "b", "c", "d", "e", "list", "int", "property", "test_a", "main", "_f"]

    def function(indent, known, method):
        name = r.choice(pool)
        lines = []
        if r.random() < 0.15:
            lines.append("# note")
        if r.random() < 0.2:
            decorators = ["@functools.lru_cache", "@note"] + ["@property"] * method
            lines.append(r.choice(decorators))
        default = r.choice(["1", "[]", "()", *known, "int", "note(1)"])
        returns = r.choice(["", "", " -> list", " -> int", " -> 'x'", " -> (1, 2)"])
        self_ = "self, " if method else ""
        lines.append(f"def {name}({self_}x={default}){returns}:")
        lines.append(f"    return {r.randint(0, 99)}, {r.choice(['x', '[]', 'None'])}")
        known.append(name)
        return [indent + line for line in lines]

    out = ["import functools", "log = []"]
    out += ["def note(f):", "    log.append(repr(f)[:12])", "    return f"]
    known = []
    for _ in range(r.randint(3, 9)):
        roll = r.random()
        if roll < 0.7:
            out += function("", known, False)
        elif roll < 0.8:
            out.append("log.append(0)")
        else:
            out.append(f"class K{r.randint(0, 9)}:")
            inner = []
            for _ in range(r.randint(1, 6)):
                out += function("    ", inner, True)
    return "\n".join(out) + "\n"


def outcome(src):
    try:
        space = runs(src)
    except Exception as exc:
        return type(exc).__name__
    shown = {}
    for name, value in space.items():
        if isinstance(value, type):
            value = {k: describe(v) for k, v in vars(value).items() if k[0] != "_" or k == "_f"}
        shown[name] = describe(value)
    return {k: v for k, v in sorted(shown.items()) if k != "__builtins__"}


def describe(value):
    code = getattr(getattr(value, "fget", None) or value, "__wrapped__", value)
    code = getattr(value, "fget", None) or code
    if hasattr(code, "__code__"):
        parts = code.__code__.co_consts, code.__annotations__, code.__defaults__
        return " ".join(" ".join(str(p).split(" at 0x")[0] for p in [*parts]).split())
    return repr(value).split(" at 0x")[0] if not isinstance(value, dict) else value


def test_random_modules_define_the_same_things():
    ran = moved = 0
    for seed in range(900):
        src = random_module(seed)
        before = outcome(src)
        if isinstance(before, str):
            continue
        r = embed(src, f"k{seed}")
        assert outcome(r["marked"]) == before, src
        ran += 1
        moved += r["order"]["moved"] > 0
    assert ran > 200
    assert moved > 40


def test_a_moved_function_can_hold_a_class_whose_methods_move():
    # The edits lie inside each other. They must not need the slow way, which
    # sorts one group of functions at a time.
    method = "        def {}(self):\n            return {!r}\n\n"
    code = "".join(
        f"def {outer}():\n    class C:\n"
        + "".join(method.format(m, outer + m) for m in ("one", "two", "three", "four"))
        + "    return C\n\n\n"
        for outer in ("alpha", "beta", "gamma", "delta")
    )
    tree = ast.parse(code)
    for key in range(20):
        new, moved = reorder(Text(code, tree), tree, lambda fid, k=key: rank(b"%d" % k, fid))
        assert canonical_program(ast.parse(new)) == canonical_program(tree)
        ids = sequences(ast.parse(new), Text(new, ast.parse(new)))
        assert len(ids) == 5
        assert all(q == sorted(q, key=lambda fid: rank(b"%d" % key, fid)) for q in ids)
        assert moved
