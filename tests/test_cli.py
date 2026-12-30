import io
import json
import os
import subprocess
import sys

import pytest

from nightshade import cli, commitment, detect
from nightshade.cli import main
from nightshade.keys import generate_key

KEY = "a-long-enough-test-key-1"


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    monkeypatch.setenv("NIGHTSHADE_KEY", KEY)
    limit = sys.getrecursionlimit()
    yield
    sys.setrecursionlimit(limit)


@pytest.fixture
def tree(tmp_path):
    with open("samples/demo.py", encoding="utf-8") as fh:
        demo = fh.read()
    root = tmp_path / "src"
    (root / "pkg").mkdir(parents=True)
    (root / "pkg" / "demo.py").write_text(demo, encoding="utf-8")
    (root / "latin.py").write_bytes(
        b"# -*- coding: latin-1 -*-\r\ns = '\xe9'\r\nx = []\r\ny = {}\r\n"
    )
    (root / "py2.py").write_text("print 'hello'\n")
    (root / "notes.txt").write_text("x = []\n")
    (root / ".venv").mkdir()
    (root / ".venv" / "dep.py").write_text("x = []\n")
    (root / "env").mkdir()
    (root / "env" / "pyvenv.cfg").write_text("home = /usr/bin\n")
    (root / "env" / "dep.py").write_text("x = []\n")
    (root / "venv").mkdir()  # an ordinary package that happens to have this name
    (root / "venv" / "mod.py").write_text("x = []\n")
    return root


def fails(capsys, *argv):
    with pytest.raises(SystemExit) as exc:
        main(argv)
    assert exc.value.code == 2
    return capsys.readouterr().err


def test_embed_to_directory_then_detect(tree, tmp_path, capsys):
    before = {p: p.read_bytes() for p in tree.rglob("*") if p.is_file()}
    out = tmp_path / "marked"
    assert main(["embed", str(tree), "--out", str(out)]) == 0
    captured = capsys.readouterr()
    assert "py2.py" in captured.err
    assert commitment(KEY) in captured.out
    assert {p: p.read_bytes() for p in before} == before
    assert (out / "py2.py").read_bytes() == before[tree / "py2.py"]  # tree stays complete
    assert not (out / ".venv").exists()
    assert not (out / "env").exists()
    assert (out / "venv" / "mod.py").exists()
    latin = (out / "latin.py").read_bytes()
    assert b"\xe9" in latin
    assert latin.count(b"\r\n") == 4

    assert main(["detect", str(out), "--exit-code"]) == 0
    assert "watermark present" in capsys.readouterr().out
    assert main(["detect", str(tree), "--exit-code"]) == 1
    assert main(["detect", str(out), "--key", "some-other-key", "--exit-code"]) == 1


def test_embed_in_place_keeps_mode_and_links(tree, capsys):
    script = tree / "pkg" / "demo.py"
    script.chmod(0o755)
    mode = script.stat().st_mode  # Windows only knows read-only or not
    link = tree / "link.py"
    link.symlink_to(script)
    assert main(["embed", str(link)]) == 0
    assert link.is_symlink()
    assert script.stat().st_mode == mode
    assert detect(script.read_text(encoding="utf-8"), KEY)["detected"]
    assert not [p for p in tree.rglob("*") if p.name.startswith(".nightshade-")]


def test_dry_run_and_json(tree, tmp_path, capsys):
    before = {p: p.read_bytes() for p in tree.rglob("*") if p.is_file()}
    argv = ["embed", str(tree), "--dry-run", "--json", "--out", str(tmp_path / "o")]
    assert main(argv) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["n_set"] > 25
    assert report["commitment"] == commitment(KEY)
    assert [f["file"] for f in report["files"] if "error" in f] == [str(tree / "py2.py")]
    assert {p: p.read_bytes() for p in before} == before
    assert not (tmp_path / "o").exists()

    assert main(["detect", str(tree), "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["detected"] is False
    assert [s["file"] for s in report["skipped"]] == [str(tree / "py2.py")]


def test_output_inside_the_source_tree_is_not_read_back(tree, capsys):
    out = tree / "marked"
    for _ in range(2):
        assert main(["embed", str(tree), "--out", str(out)]) == 0
    assert not (out / "marked").exists()


def test_exclude(tree, capsys):
    assert main(["detect", str(tree), "-v", "--exclude", "pkg", "--exclude", "py2.py"]) == 0
    out = capsys.readouterr().out
    assert "latin.py" in out
    assert "demo.py" not in out


def test_undecodable_file_is_left_alone(tree, capsys):
    bad = tree / "bad.py"
    bad.write_bytes(b"x = []\ns = '\xff\xfe'\n")
    assert main(["embed", str(tree)]) == 0
    assert bad.read_bytes() == b"x = []\ns = '\xff\xfe'\n"
    assert "bad.py" in capsys.readouterr().err
    assert main(["embed", str(bad)]) == 2  # nothing at all was marked


def test_key_sources(tree, tmp_path, capsys, monkeypatch):
    key_file = tmp_path / "my.key"
    key_file.write_text(KEY + "\n")
    monkeypatch.delenv("NIGHTSHADE_KEY")
    assert main(["commit", "--key-file", str(key_file)]) == 0
    assert capsys.readouterr().out.strip() == commitment(KEY)
    monkeypatch.setattr(sys, "stdin", io.StringIO(KEY))
    assert main(["commit", "--key-file", "-"]) == 0
    assert capsys.readouterr().out.strip() == commitment(KEY)
    assert "no key" in fails(capsys, "detect", str(tree))
    assert "key file" in fails(capsys, "detect", str(tree), "--key-file", str(tmp_path / "none"))
    assert "longer than 64" in fails(capsys, "embed", str(tree), "--key", "x" * 65)


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig", "utf-16"])
def test_key_and_name_files_as_windows_writes_them(tree, tmp_path, capsys, monkeypatch, encoding):
    # PowerShell 5 turns `nightshade keygen > my.key` into UTF-16 with a byte order mark.
    monkeypatch.delenv("NIGHTSHADE_KEY")
    key_file, names = tmp_path / "my.key", tmp_path / "names.txt"
    key_file.write_bytes((KEY + "\r\n").encode(encoding))
    names.write_bytes("Zoë\r\nBob\r\n".encode(encoding))
    assert main(["commit", "--key-file", str(key_file)]) == 0
    assert capsys.readouterr().out.strip() == commitment(KEY)
    trace = ["trace", str(tree), "--key-file", str(key_file), "--recipients", str(names)]
    assert main([*trace, "--json"]) == 0
    assert {r["recipient"] for r in json.loads(capsys.readouterr().out)["recipients"]} == {
        "Zoë",
        "Bob",
    }


def test_output_that_cannot_show_a_name(tmp_path):
    code = tmp_path / "a.py"
    code.write_text("def größe(x):\n    return x + 1\n\n\ndef b(x):\n    return [x]\n", "utf-8")
    command = [sys.executable, "-m", "nightshade", "detect", str(code), "--original", str(code)]
    env = {**os.environ, "NIGHTSHADE_KEY": KEY, "PYTHONIOENCODING": "ascii"}
    done = subprocess.run([*command, "-v"], env=env, capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    assert r"gr\xf6\xdfe" in done.stdout


def test_weak_key_warning(capsys):
    assert main(["commit", "--key", "hunter2"]) == 0
    assert "short enough to guess" in capsys.readouterr().err
    assert main(["keygen"]) == 0
    key = capsys.readouterr().out.strip()
    assert main(["commit", "--key", key]) == 0
    assert capsys.readouterr().err == ""


def test_usage_errors(tmp_path, capsys):
    assert "no such file" in fails(capsys, "detect", str(tmp_path / "missing"))
    assert "no Python files" in fails(capsys, "embed", str(tmp_path))
    assert "required" in fails(capsys)


def test_module_entry_point():
    assert os.path.exists("nightshade/__main__.py")
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert cli.__version__


def test_a_leaked_copy_names_its_recipient(tree, tmp_path, capsys):
    copies = {}
    for name in ("Alice", "Bob"):
        copies[name] = tmp_path / name
        out = str(copies[name])
        assert main(["embed", str(tree), "--out", out, "--recipient", name]) == 0
        assert name in capsys.readouterr().out
    listed = tmp_path / "team.txt"
    listed.write_text("# who has a copy\nAlice\n\nBob\nCarol\n", encoding="utf-8")
    argv = ["trace", str(copies["Bob"]), "--recipients", str(listed)]
    assert main([*argv, "--exit-code"]) == 0
    assert "copy given to: Bob" in capsys.readouterr().out
    assert main([*argv, "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["matches"] == ["Bob"]
    assert next(r["recipient"] for r in report["recipients"]) == "Bob"
    assert [s["file"] for s in report["skipped"]] == [str(copies["Bob"] / "py2.py")]

    assert main(["trace", str(tree), "--recipient", "Alice", "--exit-code"]) == 1
    assert "none of them" in capsys.readouterr().out
    assert main(["detect", str(copies["Bob"]), "--recipient", "Bob", "--exit-code"]) == 0
    assert main(["detect", str(copies["Bob"]), "--exit-code"]) == 1  # not marked with the main key
    assert "no recipients" in fails(capsys, "trace", str(tree))
    assert "empty" in fails(capsys, "embed", str(tree), "--recipient", " ")


def test_keep_order(tree, capsys):
    assert main(["embed", str(tree), "--dry-run", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["n_moved"] > 5
    assert main(["embed", str(tree), "--dry-run", "--json", "--keep-order"]) == 0
    assert json.loads(capsys.readouterr().out)["n_moved"] == 0


def test_a_new_key_never_looks_like_an_option(monkeypatch):
    drawn = iter(["-starts-with-a-dash", "--so-does-this", "fine-key"])
    monkeypatch.setattr("nightshade.keys.secrets.token_urlsafe", lambda _: next(drawn))
    assert generate_key() == "fine-key"
