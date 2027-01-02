"""Random programs: the original and the marked copy must do the same things.

Every program records what it does in a trace, including exceptions, so any
difference in evaluation order, branching or values shows up. Set
NIGHTSHADE_FUZZ_PROGRAMS to try more of them.
"""

import os
import random
import sys

import pytest

from nightshade import detect, embed


class Program:
    """Writes one random module made of the constructs Nightshade rewrites."""

    def __init__(self, seed):
        self.r = random.Random(seed)
        self.n = 0
        self.no_walrus = 0  # not allowed inside a comprehension

    def tag(self):
        self.n += 1
        return self.n

    def expr(self, depth=2):
        r = self.r
        leaf = [
            f"t({self.tag()}, a)",
            f"t({self.tag()}, b)",
            "[]",
            "{}",
            "list()",
            "dict()",
            "None",
        ]
        leaf += [str(r.randint(0, 3)), "a", "b"]
        if depth == 0:
            return r.choice(leaf)
        x, y, c = (lambda: self.expr(depth - 1)), (lambda: self.expr(depth - 1)), self.test
        return r.choice(
            [
                lambda: r.choice(leaf),
                lambda: f"({x()} if {c(depth - 1)} else {y()})",
                lambda: self.comprehension(depth),
                lambda: f"({x()}, {y()})",
                lambda: f"(lambda: {x()})()",
                self.f_string,
            ]
        )()

    def f_string(self):
        # Before 3.12 the inside of an f-string is parsed by simpler rules.
        value = self.expr(0)
        return f'f"{{{value}}}"' if sys.version_info >= (3, 12) else value

    def comprehension(self, depth):
        self.no_walrus += 1
        text = f"[v for v in {self.seq(depth)} if {self.test(depth - 1)}]"
        self.no_walrus -= 1
        return text

    def seq(self, depth):
        items = ", ".join(self.expr(max(0, depth - 1)) for _ in range(self.r.randint(1, 3)))
        return self.r.choice([f"[{items}]", f"({items},)"])

    def test(self, depth=1):
        r = self.r
        base = r.choice(
            [
                lambda: f"t({self.tag()}, a)",
                lambda: f"a in {self.seq(1)}",
                lambda: f"a not in {self.seq(1)}",
                lambda: "a is b",
                lambda: "b is not None",
                lambda: f"a == {r.randint(0, 3)}",
                lambda: f"a and t({self.tag()}, b)",
                lambda: "a" if self.no_walrus else f"(w := t({self.tag()}, b))",
            ]
        )()
        return f"not ({base})" if r.random() < 0.3 else base

    def block(self, ind, depth, loop):
        if self.r.random() < 0.12:
            return [ind + self.r.choice(["pass", "..."])]
        out = []
        for _ in range(self.r.randint(1, 4)):
            out += self.stmt(ind, depth, loop)
        return out

    def stmt(self, ind, depth, loop):
        r, sub = self.r, ind + "    "
        exits = ["return", "return None", f"return {self.expr(1)}", f"raise E({self.tag()})"]
        if loop:
            exits += ["break", "continue"]
        simple = [f"{ind}t({self.tag()}, {self.expr(2)})  # note {self.tag()}"]
        if depth == 0:
            return simple if r.random() < 0.7 else [ind + r.choice(exits)]
        kind = r.randrange(7)
        if kind == 0:
            return simple
        if kind in (1, 2):
            out = [f"{ind}if {self.test()}:", *self.block(sub, depth - 1, loop)]
            if r.random() < 0.7:
                out += [f"{ind}else:", *self.block(sub, depth - 1, loop)]
            return out
        if kind == 3:
            return [f"{ind}if {self.test()}:", f"{sub}{r.choice(exits)}"]
        if kind == 4:
            head = f"{ind}for i{self.tag()} in {self.seq(1)}:"
            return [head, *self.block(sub, depth - 1, True)]
        if kind == 5:
            body = self.block(sub, depth - 1, loop)
            return [f"{ind}try:", *body, f"{ind}except E:", *self.block(sub, depth - 1, loop)]
        name = f"g{self.tag()}"
        inner = self.block(sub, depth - 1, False)
        return [f"{ind}def {name}(a, b):", *inner, f"{ind}t({self.tag()}, {name}(b, a))"]

    def source(self):
        return "\n".join(["def main(a, b):", *self.block("    ", 3, False), ""])


def run(src):
    trace = []

    class E(Exception):
        pass

    def t(tag, value):
        trace.append((tag, "fn" if callable(value) else repr(value)))
        return value

    ns = {"t": t, "E": E}
    exec(compile(src, "<fuzz>", "exec"), ns)
    for a in (0, 1, 2, None):
        for b in (0, 3, None):
            try:
                trace.append(("result", repr(ns["main"](a, b))))
            except E as exc:
                trace.append(("raised", str(exc)))
            except TypeError as exc:  # e.g. unhashable
                trace.append(("type error", str(exc)))
    return trace


PER_CHUNK = 40
CHUNKS = max(1, int(os.environ.get("NIGHTSHADE_FUZZ_PROGRAMS", "400")) // PER_CHUNK)


@pytest.mark.parametrize("chunk", range(CHUNKS))
def test_marked_programs_behave_the_same(chunk):
    n_sites = n_flipped = 0
    for seed in range(chunk * PER_CHUNK, (chunk + 1) * PER_CHUNK):
        src = Program(seed).source()
        r = embed(src, f"key-{seed}")
        assert r["equivalent"]
        assert run(src) == run(r["marked"]), src
        assert src.count("#") == r["marked"].count("#")
        d = detect(r["marked"], f"key-{seed}", with_control=False)
        assert (d["n"], d["k"]) == (r["n_sites"], r["n_set"])
        n_sites += r["n_sites"]
        n_flipped += r["n_flipped"]
    assert n_flipped > 100
