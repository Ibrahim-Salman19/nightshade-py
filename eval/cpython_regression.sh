#!/usr/bin/env bash
# Run CPython's own test suite on a plain and a fully marked standard library.
#
#   eval/cpython_regression.sh PREFIX [test names...]
#
# PREFIX is a relocatable CPython (for example one installed by `uv python
# install`) whose lib/pythonX.Y/test holds the test suite. Some builds leave it
# out: copy Lib/test from the source release of exactly the same version.
# Nothing in PREFIX is changed. Set TMPDIR to choose where the two copies go, and
# keep it short: the multiprocessing tests need room for a socket path (108 bytes).
# Some of these tests are timing races. Repeat any that differ on both copies
# before blaming the mark.
set -euo pipefail

prefix=$(cd "$1" && pwd)
shift
repo=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/ns.XXXX")
echo "working in $work"

for copy in plain marked; do
  cp -r "$prefix" "$work/$copy"
  find "$work/$copy" -name __pycache__ -prune -exec rm -rf {} +
done

lib=$(echo "$work"/marked/lib/python3.*)
(cd "$repo" && python3 -m nightshade keygen > "$work/key" &&
  python3 -m nightshade embed "$lib" --key-file "$work/key" \
    --exclude test --exclude idlelib --exclude lib2to3 --exclude turtledemo \
    --exclude site-packages | tail -4)

for copy in plain marked; do
  tmp="$work/${copy:0:1}" # same length for both, since some tests depend on it
  mkdir "$tmp"
  (cd "$tmp" && env -u PYTHONPATH TMPDIR="$tmp" "$work/$copy/bin/python3" -W ignore \
    -m test -j0 --timeout 300 --junit-xml "$work/$copy.xml" "$@" > "$work/$copy.log" 2>&1) || true
  echo "$copy: $(grep -a '^Total tests: run=[1-9]' "$work/$copy.log" | tail -1)"
  echo "$copy: $(grep -a '^Total test files: run=' "$work/$copy.log" | tail -1)"
done

python3 - "$work/plain.xml" "$work/marked.xml" <<'PY'
import sys
import xml.etree.ElementTree as ET
from collections import Counter


def outcomes(path):
    def kind(case):
        tags = {child.tag for child in case}
        return "failed" if tags & {"failure", "error"} else "skipped" if "skipped" in tags else "ok"

    return Counter((str(c.get("name")), kind(c)) for c in ET.parse(path).getroot().iter("testcase"))


plain, marked = map(outcomes, sys.argv[1:])
if not plain or not marked:
    sys.exit("no test results: see the logs")
print(f"{(plain & marked).total()} of {plain.total()} tests have the same outcome on both copies")
for (name, kind), _ in sorted((plain - marked).items()):
    print(f"  plain only:  {kind:8} {name}")
for (name, kind), _ in sorted((marked - plain).items()):
    print(f"  marked only: {kind:8} {name}")
PY
echo "logs and results: $work"
