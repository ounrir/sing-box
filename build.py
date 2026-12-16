"""Build both rule sets with the sing-box CLI."""
import json
import re
import subprocess
import sys
from collections import defaultdict
from pathlib import Path
from tempfile import TemporaryDirectory

SOURCES = {
    "china": "https://raw.githubusercontent.com/felixonmars/dnsmasq-china-list/master/accelerated-domains.china.conf",
    "adguard": "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt",
}


def china(lines):
    domains = set()
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        match = re.fullmatch(r"server=/([a-zA-Z0-9_.-]+)/\S+", line)
        if not match:
            raise ValueError(f"Unexpected dnsmasq entry: {line!r}")
        domains.add(match[1].lower())
    if not domains:
        raise ValueError("Empty dnsmasq list")
    return [{"domain_suffix": sorted(domains)}]


def domain_condition(mask):
    match = re.fullmatch(r"(\|\||\|)?([a-zA-Z0-9_.*-]+)(\^\|?|\|)?", mask)
    if not match:
        return None
    anchor, host, end = match.groups()
    host = host.lower()
    if "*" not in host:
        if anchor == "||" and end:
            return "domain_suffix", host
        if (anchor == "|" and end) or (not anchor and not end and not host.startswith(".")):
            return "domain", host

    # RE2 searches inside the domain unless the filter specifies a boundary.
    start = {"||": r"(^|\.)", "|": "^", None: ""}[anchor]
    pattern = ".*".join(part.replace(".", r"\.") for part in re.split(r"\*+", host))
    return "domain_regex", start + pattern + ("$" if end else "")


def adguard(lines):
    entries = {line.strip() for line in lines}
    entries = {s for s in entries if s and not s.startswith(("!", "#"))}
    disabled = {s.removesuffix("$badfilter") for s in entries if s.endswith("$badfilter")}
    block, allow, important = (defaultdict(set) for _ in range(3))
    skipped = 0
    for entry in entries - disabled:
        if entry.endswith("$badfilter"):
            continue
        if entry.startswith("@@"):
            group, mask = allow, entry[2:]
        elif entry.endswith("$important"):
            group, mask = important, entry.removesuffix("$important")
        else:
            group, mask = block, entry
        condition = domain_condition(mask)
        if condition is None:
            skipped += 1
            continue
        field, value = condition
        group[field].add(value)

    if not block:
        raise ValueError("Empty AdGuard block list")
    print(f"Skipped {skipped} unsupported AdGuard entries", file=sys.stderr)

    def rule(group):
        return {key: sorted(group[key]) for key in sorted(group)}

    # Top-level rules are ORed. Exceptions apply only to ordinary blocks.
    normal = rule(block)
    if allow:
        normal = {"type": "logical", "mode": "and",
                  "rules": [normal, dict(rule(allow), invert=True)]}
    return [rule(important), normal] if important else [normal]


def build():
    with TemporaryDirectory(dir=".") as tmp:
        for name, convert in [("china", china), ("adguard", adguard)]:
            raw = Path(tmp, name + ".txt")
            subprocess.run(["curl", "-fsSL", "--retry", "3", "-o", raw, SOURCES[name]], check=True)
            with raw.open(encoding="utf-8-sig") as lines:
                rules = convert(lines)
            source = raw.with_suffix(".json")
            source.write_text(json.dumps({"version": 3, "rules": rules}), encoding="utf-8")
            subprocess.run(["sing-box", "rule-set", "compile", "-o", raw.with_suffix(".srs"), source],
                           check=True)
        for name in SOURCES:
            Path(tmp, name + ".srs").replace(name + ".srs")


if __name__ == "__main__":
    build()
