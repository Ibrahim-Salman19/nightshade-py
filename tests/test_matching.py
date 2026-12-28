"""Recognising renamed functions with the help of the original source."""

import json
from pathlib import Path

import pytest

from api.index import ApiError, route_post
from nightshade import Original, detect, detect_many, embed, trace
from nightshade.attacks import rename, sort_functions
from nightshade.cli import main
from nightshade.detection import order_report, read_files
from nightshade.keys import recipient_key
from nightshade.matching import _functions
from nightshade.text import read

ROOT = Path(__file__).resolve().parent.parent
KEY = "a-key-for-the-matching-tests"
PROGRAMS = [ROOT / "samples/demo.py", *sorted((ROOT / "eval/samples").glob("*.py"))]
ORDERS = ROOT / "eval/samples/orders.py"


def load(path):
    return path.read_text(encoding="utf-8")


@pytest.mark.parametrize("path", PROGRAMS, ids=lambda p: p.stem)
def test_renamed_functions_are_recognised(path):
    source = load(path)
    marked = embed(source, KEY)["marked"]
    renamed = rename(marked)
    by_name = detect(renamed, KEY)["order"]
    by_content = detect(renamed, KEY, original=Original([("a.py", source)]))["order"]
    assert by_name["in_order"] < by_name["pairs"]
    assert by_content["in_order"] == by_content["pairs"] >= 10
    assert by_content["p"] < 1e-6


@pytest.mark.parametrize("path", PROGRAMS, ids=lambda p: p.stem)
def test_every_match_is_the_right_function(path):
    source = load(path)
    before, after = (_functions(read(code)[1]) for code in (source, rename(source)))
    original = Original([("a.py", source)])
    matches = original.match_index(read(rename(source))[1])
    assert len(matches) >= 0.8 * len(before)
    assert {before[r].name for r in matches} == {
        original.functions[i].name for i in matches.values()
    }
    assert all(r == i for r, i in matches.items())
    assert len(after) == len(before)


@pytest.mark.parametrize("path", PROGRAMS, ids=lambda p: p.stem)
def test_unmarked_code_stays_at_chance(path):
    """Even if the marked copy is passed as the original, by mistake or on purpose."""
    source = load(path)
    keys = [f"unrelated-key-{i}" for i in range(5000)]
    for compare_with in (source, embed(source, KEY)["marked"]):
        found = read_files([("a.py", rename(source))], Original([("a.py", compare_with)]))
        assert found.pooled.pairs >= 10
        ps = [order_report(k.encode(), found.pooled.order)["p"] for k in keys]
        assert sum(p < 0.05 for p in ps) <= 300  # at most 250 expected, deviation 15
        assert sum(p < 0.001 for p in ps) <= 13  # at most 5 expected


def test_order_of_the_original_does_not_matter():
    source = load(PROGRAMS[0])
    marked = rename(embed(source, KEY)["marked"])
    results = [
        detect(marked, KEY, original=Original([("a.py", o)]))["p"]
        for o in (source, sort_functions(source), embed(source, "another-key-entirely")["marked"])
    ]
    assert max(results) < 1e-9


def test_functions_that_look_the_same_are_left_out():
    source = (
        "def a(x):\n    return x + 1\n\n\ndef b(x):\n    return x + 1\n\n\ndef c(x):\n    pass\n"
    )
    renamed = source.replace("def a", "def p").replace("def b", "def q")
    matches = Original([("a.py", source)]).match_index(read(renamed)[1])
    assert not {0, 1} & matches.keys()


def test_callers_are_recognised_through_the_functions_they_call():
    source = (
        'def load():\n    return open("inventory.csv").read()\n\n\n'
        "def alpha(x):\n    return load() + x\n\n\n"
        "def beta(x):\n    return x + x\n"
    )
    renamed = source.replace("load", "f1").replace("alpha", "f2").replace("beta", "f3")
    names = [f.name for f in _functions(read(source)[1])]
    original = Original([("a.py", source)])
    found = original.match_index(read(renamed)[1])
    assert names[found[1]] == "alpha"


def test_the_same_function_in_two_files_counts_once():
    source = load(PROGRAMS[0])
    marked = embed(source, KEY)["marked"]
    original = Original([("a.py", source)])
    once = detect_many([("a.py", marked)], KEY, original=original)
    twice = detect_many([("a.py", marked), ("b.py", marked)], KEY, original=original)
    assert twice["order"] == once["order"]


def test_unreadable_original_files_are_reported():
    original = Original([("bad.py", "def ("), ("good.py", "def f(): pass")])
    assert [s["file"] for s in original.skipped] == ["bad.py"]
    assert [f.name for f in original.functions] == ["f"]
    assert not Original([]).functions


def test_trace_a_renamed_copy():
    source = load(ORDERS)
    leaked = rename(embed(source, recipient_key(KEY, "bob"))["marked"])
    original = Original([("a.py", source)])
    r = trace([("x.py", leaked)], KEY, ["alice", "bob", "carol"], original=original)
    assert r["matches"] == ["bob"]


# --------------------------------------------------------------------------- #
# command line and web API
# --------------------------------------------------------------------------- #
@pytest.fixture
def renamed_copy(tmp_path):
    source = load(ORDERS)
    (tmp_path / "mine").mkdir()
    (tmp_path / "mine/orders.py").write_text(source, encoding="utf-8")
    (tmp_path / "found.py").write_text(rename(embed(source, KEY)["marked"]), encoding="utf-8")
    return tmp_path


def test_cli_detect_with_original(renamed_copy, capsys):
    found, mine = str(renamed_copy / "found.py"), str(renamed_copy / "mine")
    assert main(["detect", found, "--key", KEY, "--original", mine]) == 0
    out = capsys.readouterr().out
    assert "order      16/16 match" in out
    assert "movable functions recognised" in out
    assert main(["detect", found, "--key", KEY, "--original", mine, "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["order"]["in_order"] == 16


def test_cli_trace_with_original(tmp_path, capsys):
    source = load(ORDERS)
    (tmp_path / "mine.py").write_text(source, encoding="utf-8")
    leaked = rename(embed(source, recipient_key(KEY, "bob"))["marked"])
    (tmp_path / "leak.py").write_text(leaked, encoding="utf-8")
    args = ["trace", str(tmp_path / "leak.py"), "--key", KEY, "--recipient", "bob"]
    assert main([*args, "--recipient", "al", "--original", str(tmp_path / "mine.py")]) == 0
    assert "order 16/16" in capsys.readouterr().out


def test_cli_original_without_functions(renamed_copy, capsys):
    empty = renamed_copy / "empty.py"
    empty.write_text("x = 1\n", encoding="utf-8")
    with pytest.raises(SystemExit) as exit_:
        main(["detect", str(renamed_copy / "found.py"), "--key", KEY, "--original", str(empty)])
    assert exit_.value.code == 2
    assert "no functions to compare with" in capsys.readouterr().err


def test_api_takes_the_original():
    source = load(ORDERS)
    marked = embed(source, KEY)["marked"]
    body = {"code": marked, "key": KEY, "attack": "rename"}
    without = route_post("attack", body)["detect"]["order"]
    with_it = route_post("attack", {**body, "original": source})["detect"]["order"]
    assert without["in_order"] < 14
    assert with_it["in_order"] == with_it["pairs"] == 16
    body = {"code": rename(marked), "key": KEY, "original": source}
    assert route_post("detect", body)["order"] == with_it


@pytest.mark.parametrize(
    ("original", "status"), [(7, 400), ("def (", 400), ("x = 1\n" * 40_000, 413)]
)
def test_api_checks_the_original(original, status):
    with pytest.raises(ApiError) as err:
        route_post("detect", {"code": "x = 1", "key": KEY, "original": original})
    assert err.value.status == status
