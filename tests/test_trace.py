"""One key per recipient, derived from the owner's key."""

import pytest

from nightshade import detect, embed, recipient_key, trace
from nightshade.keys import InvalidKey

MASTER = "a-long-enough-test-key-1"


@pytest.fixture(scope="module")
def orders():
    with open("eval/samples/orders.py", encoding="utf-8") as fh:
        return fh.read()


def test_recipient_keys():
    key = recipient_key(MASTER, "Alice")
    # A storage format: copies already handed out depend on it.
    assert key == "e8f9b8a60ae1816a70c28f1131eb9a44c7f09c7bcde2d0d41aa00c1e866c02ba"
    assert recipient_key(MASTER, " Alice ") == key
    assert recipient_key(MASTER, "Zoe\u0308") == recipient_key(MASTER, "Zo\u00eb")
    assert len({recipient_key(m, n) for m in (MASTER, "x") for n in ("Alice", "Bob")}) == 4
    with pytest.raises(InvalidKey):
        recipient_key(MASTER, "  ")
    with pytest.raises(InvalidKey):
        recipient_key("x" * 65, "Alice")


def test_the_right_recipient_among_many(orders):
    names = [f"person-{i}" for i in range(500)]
    leaked = embed(orders, recipient_key(MASTER, "person-123"))["marked"]
    r = trace([("orders.py", leaked)], MASTER, names)
    assert r["matches"] == ["person-123"]
    single = detect(leaked, recipient_key(MASTER, "person-123"))
    assert r["recipients"][0]["p"] == pytest.approx(500 * single["p"])  # every name tried counts


def test_nobody_is_accused_over_unmarked_code(orders):
    accused = sum(
        bool(trace([("orders.py", orders)], f"owner-{i}", [f"p{j}" for j in range(20)])["matches"])
        for i in range(100)
    )
    assert accused <= 1  # each list of names is wrong with a chance below 1 in 1,000


def test_names_are_tried_once(orders):
    assert len(trace([("a.py", orders)], MASTER, ["A", "B", "A"])["recipients"]) == 2
    with pytest.raises(ValueError, match="no recipients"):
        trace([("a.py", orders)], MASTER, [])
