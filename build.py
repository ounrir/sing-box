"""Build domain and IP rule sets with the sing-box CLI."""
import json
import re
import subprocess
import sys
from collections import defaultdict
from ipaddress import collapse_addresses
from pathlib import Path
from tempfile import TemporaryDirectory

import maxminddb

SOURCES = {
    "geosite-cn": "https://raw.githubusercontent.com/felixonmars/dnsmasq-china-list/master/accelerated-domains.china.conf",
    "adguard": "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt",
    "geoip-cn": "https://raw.githubusercontent.com/NobyDa/geoip/release/Private-GeoIP-CN.mmdb",
}


def geosite_cn(lines):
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


def geoip_cn(path):
    networks = {4: [], 6: []}
    with maxminddb.open_database(str(path)) as database:
        for network, record in database:
            if record.get("country", {}).get("iso_code") == "CN":
                networks[network.version].append(network)

    cidrs = []
    for version, ranges in networks.items():
        if not ranges:
            raise ValueError(f"No CN IPv{version} networks in GeoIP database")
        cidrs.extend(map(str, collapse_addresses(ranges)))
    return [{"ip_cidr": cidrs}]


def build():
    text_converters = {"geosite-cn": geosite_cn, "adguard": adguard}
    with TemporaryDirectory(dir=".") as tmp:
        for name, url in SOURCES.items():
            raw = Path(tmp, name + Path(url).suffix)
            subprocess.run(["curl", "-fsSL", "--retry", "3", "-o", raw, url], check=True)
            if name == "geoip-cn":
                rules = geoip_cn(raw)
            else:
                with raw.open(encoding="utf-8-sig") as lines:
                    rules = text_converters[name](lines)
            source = raw.with_suffix(".json")
            source.write_text(json.dumps({"version": 3, "rules": rules}), encoding="utf-8")
            subprocess.run(["sing-box", "rule-set", "compile", "-o", raw.with_suffix(".srs"), source],
                           check=True)
        for name in SOURCES:
            Path(tmp, name + ".srs").replace(name + ".srs")


if __name__ == "__main__":
    build()
