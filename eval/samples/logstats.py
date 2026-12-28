"""Summarise web server access logs from the command line."""

import re
import sys
from collections import Counter, defaultdict

LINE = re.compile(r'(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+) [^"]*" (\d{3}) (\d+|-)')


def parse_line(line):
    """One log line as a dict, or None if it is not in the common format."""
    match = LINE.match(line)
    if match is None:
        return None
    host, when, method, path, status, size = match.groups()
    return {
        "host": host,
        "hour": when.split(":")[1],
        "method": method,
        "path": path,
        "status": int(status),
        "size": 0 if size == "-" else int(size),
    }


def read_entries(handle):
    skipped = 0
    entries = []
    for line in handle:
        entry = parse_line(line)
        if entry is None:
            skipped += 1
        else:
            entries.append(entry)
    return entries, skipped


def strip_query(path):
    return path.split("?", 1)[0]


def top_pages(entries, limit=10):
    counts = Counter()
    for entry in entries:
        if entry["method"] in ["GET", "HEAD"] and entry["status"] < 400:
            counts[strip_query(entry["path"])] += 1
    return counts.most_common(limit)


def error_rate(entries):
    """Share of requests that ended in a 4xx or 5xx status."""
    if not entries:
        return 0.0
    failed = 0
    for entry in entries:
        if entry["status"] >= 400:
            failed += 1
    return failed / len(entries)


def traffic_by_hour(entries):
    hours = defaultdict(int)
    for entry in entries:
        hours[entry["hour"]] += entry["size"]
    return dict(sorted(hours.items()))


def busiest_hosts(entries, limit=5):
    counts = {}
    for entry in entries:
        if entry["host"] in counts:
            counts[entry["host"]] += 1
        else:
            counts[entry["host"]] = 1
    return sorted(counts.items(), key=lambda item: (-item[1], item[0]))[:limit]


def broken_links(entries):
    found = set()
    for entry in entries:
        if entry["status"] != 404:
            continue
        found.add(strip_query(entry["path"]))
    return sorted(found)


def human_size(size):
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024:
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TB"


def bar(value, largest, width=30):
    if largest == 0:
        return ""
    return "#" * round(width * value / largest)


def print_report(entries, skipped, out=sys.stdout):
    print(f"{len(entries)} requests, {skipped} lines skipped", file=out)
    print(f"error rate: {error_rate(entries):.1%}", file=out)
    print("\nTop pages", file=out)
    for path, count in top_pages(entries):
        print(f"  {count:6} {path}", file=out)
    hours = traffic_by_hour(entries)
    largest = max(hours.values(), default=0)
    print("\nTraffic by hour", file=out)
    for hour, size in hours.items():
        print(f"  {hour} {bar(size, largest):30} {human_size(size)}", file=out)
    links = broken_links(entries)
    if links:
        print("\nBroken links", file=out)
        for path in links:
            print(f"  {path}", file=out)
    else:
        print("\nNo broken links", file=out)


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if not argv:
        print("usage: logstats.py LOGFILE", file=sys.stderr)
        return 2
    with open(argv[0], encoding="utf-8", errors="replace") as handle:
        entries, skipped = read_entries(handle)
    print_report(entries, skipped)
    return 0


if __name__ == "__main__":
    sys.exit(main())
