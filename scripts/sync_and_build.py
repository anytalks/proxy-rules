#!/usr/bin/env python3
"""Unified rule synchronization and dual-client artifact builder.

Reads:
  - custom/self.list
  - custom/surge-url-reject.list
  - config/routing.json
  - config/groups.json

Generates:
  - rules/surge/...      (Surge RULE-SET / DOMAIN-SET files)
  - rules/mihomo/...     (Mihomo/Clash MRS & YAML rule-provider files)
  - generated/surge-rules.conf
  - generated/mihomo-routing.yaml
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Iterable

try:
    import yaml  # type: ignore
except ImportError:
    yaml = None

ROOT = Path(__file__).resolve().parent.parent

POLICY_TO_ID = {
    "广告地址": "self-ads",
    "DIRECT": "self-direct",
    "meta": "self-meta",
    "Google": "self-google",
    "ChatGpt": "self-ai",
    "WECHAT": "self-wechat",
    "EmbyTV": "self-emby",
    "国外视频": "self-global-media",
    "国内视频": "self-domestic-media",
    "苹果服务": "self-apple",
    "学术": "self-scholar",
    "其他地址": "self-other",
    "代理选择": "self-proxy",
    "国内地址": "self-domestic",
}

SURGE_ALLOWED_TYPES = {
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD",
    "DOMAIN-WILDCARD",
    "IP-CIDR",
    "IP-CIDR6",
    "IP-ASN",
    "USER-AGENT",
    "URL-REGEX",
    "PROCESS-NAME",
    "DEST-PORT",
    "SRC-IP",
    "PROTOCOL",
    "AND",
    "OR",
    "NOT",
}

MIHOMO_ALLOWED_TYPES = {
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD",
    "DOMAIN-WILDCARD",
    "DOMAIN-REGEX",
    "IP-CIDR",
    "IP-CIDR6",
    "SRC-IP-CIDR",
    "DST-PORT",
    "SRC-PORT",
    "IN-PORT",
    "PROCESS-NAME",
    "PROCESS-PATH",
    "NETWORK",
}

SURGE_ONLY_OPTIONS = {"extended-matching", "pre-matching"}


def write_lf_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    if normalized and not normalized.endswith("\n"):
        normalized += "\n"
    path.write_bytes(normalized.encode("utf-8"))


def write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def fetch_bytes(url: str, retries: int = 4, timeout: int = 30) -> bytes:
    last_err: Exception | None = None
    for attempt in range(1, retries + 1):
        try:
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "anytalks-proxy-rules-sync/1.0"},
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read()
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_err = exc
            if attempt < retries:
                time.sleep(min(2**attempt, 8))
    raise RuntimeError(f"Failed to download {url} after {retries} attempts: {last_err}")


def fetch_text(url: str) -> str:
    return fetch_bytes(url).decode("utf-8", errors="replace")


def yaml_single_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def render_yaml_payload(items: list[str], header: str | None = None) -> str:
    lines: list[str] = []
    if header:
        lines.append(f"# {header}")
    lines.append("payload:")
    for item in items:
        lines.append(f"  - {yaml_single_quote(item)}")
    return "\n".join(lines) + "\n"


def dedupe_preserve(items: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def parse_classical_rule_lines(raw_text: str) -> list[str]:
    """Parse either Clash YAML (payload:) or plain Surge .list rule lines."""
    rules: list[str] = []
    for raw_line in raw_text.splitlines():
        s = raw_line.strip()
        if not s or s.startswith("#") or s.startswith("//") or s == "payload:":
            continue
        if s.startswith("- "):
            s = s[2:].strip()
        elif s.startswith("-") and not s.startswith("- "):
            s = s[1:].strip()
        if len(s) >= 2 and ((s[0] == "'" and s[-1] == "'") or (s[0] == '"' and s[-1] == '"')):
            quote = s[0]
            s = s[1:-1]
            if quote == "'":
                s = s.replace("''", "'")
            else:
                s = s.replace('\\"', '"')
        # Remove inline YAML trailing comment outside quotes if any
        if " #" in s and not s.startswith("URL-REGEX"):
            s = s.split(" #", 1)[0].strip()
        if s:
            rules.append(s)
    return rules


def split_rule_parts(rule: str) -> tuple[str, list[str]]:
    parts = [p.strip() for p in rule.split(",")]
    return parts[0].upper(), parts[1:]


def should_strip_rule(rule: str, strip_set: set[str]) -> bool:
    if not strip_set:
        return False
    if rule in strip_set:
        return True
    # Also match without trailing ',no-resolve'
    if rule.endswith(",no-resolve") and rule[: -len(",no-resolve")] in strip_set:
        return True
    return False


def to_surge_rule(rule: str) -> str | None:
    if not rule:
        return None
    if rule.startswith(("AND,", "OR,", "NOT,")):
        return rule
    rtype, rest = split_rule_parts(rule)
    if rtype not in SURGE_ALLOWED_TYPES or not rest:
        return None
    if rtype == "PROCESS-NAME" and rest[0].lower().endswith(".exe"):
        return None
    return ",".join([rtype, *rest])


def to_mihomo_rule(rule: str) -> str | None:
    if not rule:
        return None
    if rule.startswith(("AND,", "OR,", "NOT,")):
        return None
    rtype, rest = split_rule_parts(rule)
    if rtype == "DEST-PORT":
        # Skip malformed or map clean single/range port to Mihomo DST-PORT
        if rest and re.fullmatch(r"[\d\-/]+", rest[0]):
            rtype = "DST-PORT"
        else:
            return None
    if rtype not in MIHOMO_ALLOWED_TYPES or not rest:
        return None
    cleaned_rest = [rest[0]]
    for opt in rest[1:]:
        if opt.lower() in SURGE_ONLY_OPTIONS:
            continue
        cleaned_rest.append(opt)
    return ",".join([rtype, *cleaned_rest])


def build_custom_rules() -> dict[str, dict[str, list[str]]]:
    self_list = ROOT / "custom" / "self.list"
    if not self_list.exists():
        raise FileNotFoundError(f"Missing {self_list}")

    surge_buckets: dict[str, list[str]] = {sid: [] for sid in POLICY_TO_ID.values()}
    mihomo_buckets: dict[str, list[str]] = {sid: [] for sid in POLICY_TO_ID.values()}

    for lineno, raw in enumerate(self_list.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        surge_only = "# [surge-only]" in line
        mihomo_only = "# [mihomo-only]" in line
        if " #" in line:
            line = line.split(" #", 1)[0].strip()

        parts = [p.strip() for p in line.split(",")]
        if len(parts) < 3:
            raise ValueError(f"Invalid rule at custom/self.list:{lineno}: {raw}")
        rtype, value, policy, *opts = parts
        if policy not in POLICY_TO_ID:
            raise ValueError(f"Unknown policy '{policy}' at custom/self.list:{lineno}")

        sid = POLICY_TO_ID[policy]
        payload_rule = ",".join([rtype, value, *opts])

        if not mihomo_only:
            sr = to_surge_rule(payload_rule)
            if sr and sr not in surge_buckets[sid]:
                surge_buckets[sid].append(sr)
        if not surge_only:
            mr = to_mihomo_rule(payload_rule)
            if mr and mr not in mihomo_buckets[sid]:
                mihomo_buckets[sid].append(mr)

    for sid in POLICY_TO_ID.values():
        surge_out = ROOT / "rules" / "surge" / f"{sid}.list"
        mihomo_out = ROOT / "rules" / "mihomo" / "custom" / f"{sid}.yaml"
        header = "Auto-generated from custom/self.list — do not edit directly"
        write_lf_text(
            surge_out,
            f"# {header}\n" + ("\n".join(surge_buckets[sid]) + "\n" if surge_buckets[sid] else ""),
        )
        write_lf_text(mihomo_out, render_yaml_payload(mihomo_buckets[sid], header=header))

    return {"surge": surge_buckets, "mihomo": mihomo_buckets}


def convert_geosite_list_to_domainset(raw_text: str) -> list[str]:
    entries: list[str] = []
    for raw in raw_text.splitlines():
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        if "*" in s or "/" in s or " " in s:
            continue
        if s.startswith("+."):
            entries.append("." + s[2:])
        else:
            entries.append(s)
    return dedupe_preserve(entries)


def convert_cidr_lines(raw_text: str) -> tuple[list[str], list[str]]:
    """Return (mihomo_cidrs, surge_ip_rules)."""
    mihomo_cidrs: list[str] = []
    surge_rules: list[str] = []
    for line in parse_classical_rule_lines(raw_text):
        # Accept either plain CIDR (0.0.0.0/8) or IP-CIDR,0.0.0.0/8
        cidr = line.split(",")[1].strip() if line.startswith(("IP-CIDR,", "IP-CIDR6,")) else line
        net = ipaddress.ip_network(cidr, strict=False)
        norm = str(net)
        mihomo_cidrs.append(norm)
        prefix = "IP-CIDR" if net.version == 4 else "IP-CIDR6"
        surge_rules.append(f"{prefix},{norm}")
    return dedupe_preserve(mihomo_cidrs), dedupe_preserve(surge_rules)


def sync_upstream_rulesets(routing: dict) -> dict[str, dict[str, str]]:
    """Sync every ruleset and return client-specific relative paths for generated configs."""
    paths_map: dict[str, dict[str, str]] = {}

    for entry in routing["rulesets"]:
        rid = entry["id"]
        kind = entry["kind"]
        paths_map[rid] = {}

        if kind == "custom":
            paths_map[rid]["surge_rel"] = f"rules/surge/{rid}.list"
            paths_map[rid]["surge_type"] = "RULE-SET"
            paths_map[rid]["mihomo_rel"] = f"rules/mihomo/custom/{rid}.yaml"
            paths_map[rid]["mihomo_behavior"] = "classical"
            paths_map[rid]["mihomo_format"] = "yaml"

        elif kind == "surge_only":
            surge_rel = f"rules/surge/{rid}.list" if entry.get("sourceFile") else f"rules/surge/rules/{rid}.list"
            if entry.get("sourceFile"):
                src_path = ROOT / entry["sourceFile"]
                raw_text = src_path.read_text(encoding="utf-8")
            else:
                raw_text = fetch_text(entry["url"])
            lines = [
                l.strip()
                for l in raw_text.splitlines()
                if l.strip() and not l.strip().startswith("#")
            ]
            write_lf_text(
                ROOT / surge_rel,
                f"# Auto-synced for {rid}\n" + "\n".join(dedupe_preserve(lines)) + "\n",
            )
            paths_map[rid]["surge_rel"] = surge_rel
            paths_map[rid]["surge_type"] = "RULE-SET"

        elif kind == "mihomo_only":
            raw_text = fetch_text(entry["url"])
            parsed = parse_classical_rule_lines(raw_text)
            mihomo_rules = dedupe_preserve(filter(None, (to_mihomo_rule(r) for r in parsed)))
            mihomo_rel = f"rules/mihomo/classical/{rid}.yaml"
            write_lf_text(ROOT / mihomo_rel, render_yaml_payload(mihomo_rules, header=f"Synced from {entry['url']}"))
            paths_map[rid]["mihomo_rel"] = mihomo_rel
            paths_map[rid]["mihomo_behavior"] = "classical"
            paths_map[rid]["mihomo_format"] = "yaml"

        elif kind == "geosite":
            meta_name = entry["metaName"]
            mrs_url = f"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/{meta_name}.mrs"
            list_url = f"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/{meta_name}.list"

            mrs_bytes = fetch_bytes(mrs_url)
            mihomo_rel = f"rules/mihomo/geosite/{meta_name}.mrs"
            write_bytes(ROOT / mihomo_rel, mrs_bytes)

            list_text = fetch_text(list_url)
            domainset = convert_geosite_list_to_domainset(list_text)
            if not domainset:
                raise RuntimeError(f"Empty geosite domainset for {meta_name}")
            surge_rel = f"rules/surge/domainset/{meta_name}.domainset"
            write_lf_text(ROOT / surge_rel, "\n".join(domainset) + "\n")

            paths_map[rid]["surge_rel"] = surge_rel
            paths_map[rid]["surge_type"] = "DOMAIN-SET"
            paths_map[rid]["mihomo_rel"] = mihomo_rel
            paths_map[rid]["mihomo_behavior"] = "domain"
            paths_map[rid]["mihomo_format"] = "mrs"

        elif kind == "geoip":
            meta_name = entry["metaName"]
            mrs_url = f"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip/{meta_name}.mrs"
            mrs_bytes = fetch_bytes(mrs_url)
            mihomo_rel = f"rules/mihomo/geoip/{meta_name}.mrs"
            write_bytes(ROOT / mihomo_rel, mrs_bytes)

            paths_map[rid]["mihomo_rel"] = mihomo_rel
            paths_map[rid]["mihomo_behavior"] = "ipcidr"
            paths_map[rid]["mihomo_format"] = "mrs"

            if entry.get("surgeNativeGeoip"):
                paths_map[rid]["surge_native"] = f"GEOIP,{meta_name.upper()},{entry['policy']}"
            else:
                list_url = f"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip/{meta_name}.list"
                list_text = fetch_text(list_url)
                _, surge_rules = convert_cidr_lines(list_text)
                if not surge_rules:
                    raise RuntimeError(f"Empty geoip list for {meta_name}")
                surge_rel = f"rules/surge/rules/{rid}.list"
                write_lf_text(
                    ROOT / surge_rel,
                    f"# Auto-synced from {list_url}\n" + "\n".join(surge_rules) + "\n",
                )
                paths_map[rid]["surge_rel"] = surge_rel
                paths_map[rid]["surge_type"] = "RULE-SET"

        elif kind == "ipcidr":
            raw_text = fetch_text(entry["url"])
            mihomo_cidrs, surge_rules = convert_cidr_lines(raw_text)
            if not mihomo_cidrs or not surge_rules:
                raise RuntimeError(f"Empty ipcidr ruleset for {rid}")
            mihomo_rel = f"rules/mihomo/ipcidr/{rid}.yaml"
            surge_rel = f"rules/surge/rules/{rid}.list"
            write_lf_text(ROOT / mihomo_rel, render_yaml_payload(mihomo_cidrs, header=f"Synced from {entry['url']}"))
            write_lf_text(
                ROOT / surge_rel,
                f"# Auto-synced from {entry['url']}\n" + "\n".join(surge_rules) + "\n",
            )
            paths_map[rid]["surge_rel"] = surge_rel
            paths_map[rid]["surge_type"] = "RULE-SET"
            paths_map[rid]["mihomo_rel"] = mihomo_rel
            paths_map[rid]["mihomo_behavior"] = "ipcidr"
            paths_map[rid]["mihomo_format"] = "yaml"

        elif kind == "domain":
            raw_text = fetch_text(entry["url"])
            strip_keywords = [k.lower() for k in entry.get("stripDomainKeywords", [])]
            mihomo_domains: list[str] = []
            surge_domains: list[str] = []
            for item in parse_classical_rule_lines(raw_text):
                if "*" in item or "/" in item or " " in item or "," in item:
                    continue
                low = item.lower()
                if any(kw in low for kw in strip_keywords):
                    continue
                mihomo_domains.append(item)
                surge_domains.append("." + item[2:] if item.startswith("+.") else item)

            mihomo_domains = dedupe_preserve(mihomo_domains)
            surge_domains = dedupe_preserve(surge_domains)
            if not mihomo_domains or not surge_domains:
                raise RuntimeError(f"Empty domain ruleset after filtering for {rid}")

            mihomo_rel = f"rules/mihomo/domain/{rid}.yaml"
            surge_rel = f"rules/surge/domainset/{rid}.domainset"
            write_lf_text(
                ROOT / mihomo_rel,
                render_yaml_payload(mihomo_domains, header=f"Synced from {entry['url']}"),
            )
            write_lf_text(ROOT / surge_rel, "\n".join(surge_domains) + "\n")

            paths_map[rid]["surge_rel"] = surge_rel
            paths_map[rid]["surge_type"] = "DOMAIN-SET"
            paths_map[rid]["mihomo_rel"] = mihomo_rel
            paths_map[rid]["mihomo_behavior"] = "domain"
            paths_map[rid]["mihomo_format"] = "yaml"

        elif kind == "classical":
            raw_text = fetch_text(entry["url"])
            strip_set = set(entry.get("stripRules", []))
            parsed = [r for r in parse_classical_rule_lines(raw_text) if not should_strip_rule(r, strip_set)]

            surge_rules = dedupe_preserve(filter(None, (to_surge_rule(r) for r in parsed)))
            mihomo_rules = dedupe_preserve(filter(None, (to_mihomo_rule(r) for r in parsed)))
            if not surge_rules or not mihomo_rules:
                raise RuntimeError(f"Empty classical ruleset after filtering for {rid}")

            surge_rel = f"rules/surge/rules/{rid}.list"
            mihomo_rel = f"rules/mihomo/classical/{rid}.yaml"
            write_lf_text(
                ROOT / surge_rel,
                f"# Auto-synced from {entry['url']}\n" + "\n".join(surge_rules) + "\n",
            )
            write_lf_text(
                ROOT / mihomo_rel,
                render_yaml_payload(mihomo_rules, header=f"Synced from {entry['url']}"),
            )
            paths_map[rid]["surge_rel"] = surge_rel
            paths_map[rid]["surge_type"] = "RULE-SET"
            paths_map[rid]["mihomo_rel"] = mihomo_rel
            paths_map[rid]["mihomo_behavior"] = "classical"
            paths_map[rid]["mihomo_format"] = "yaml"

        else:
            raise ValueError(f"Unsupported ruleset kind: {kind}")

        print(f"Synced {rid:20s} ({kind})")

    return paths_map


def build_generated_routing(routing: dict, paths_map: dict[str, dict[str, str]]) -> None:
    repo = routing["repo"]
    branch = routing["branch"]
    interval = routing["updateInterval"]
    raw_base = f"https://raw.githubusercontent.com/{repo}/{branch}"
    provider_proxy = routing["mihomoProviderProxy"]

    # 1. Surge [Rule] body
    surge_lines: list[str] = [
        "# Auto-generated from config/routing.json — do not edit directly",
        *routing["bootstrapRules"],
    ]
    for entry in routing["rulesets"]:
        rid = entry["id"]
        policy = entry["policy"]
        meta = paths_map[rid]
        if "surge_native" in meta:
            surge_lines.append(meta["surge_native"])
            continue
        if "surge_rel" not in meta:
            continue
        url = f"{raw_base}/{meta['surge_rel']}"
        rtype = meta["surge_type"]
        if rtype == "DOMAIN-SET":
            # DOMAIN-SET does not accept no-resolve in Surge
            surge_lines.append(f"DOMAIN-SET,{url},{policy},update-interval={interval}")
        else:
            if entry.get("noResolve"):
                surge_lines.append(f"RULE-SET,{url},{policy},no-resolve,update-interval={interval}")
            else:
                surge_lines.append(f"RULE-SET,{url},{policy},update-interval={interval}")

    surge_lines.append(routing["surgeFallback"])
    write_lf_text(ROOT / "generated" / "surge-rules.conf", "\n".join(surge_lines) + "\n")

    # 2. Mihomo rule-providers + rules YAML
    mihomo_lines: list[str] = [
        "# Auto-generated from config/routing.json — do not edit directly",
        "rule-providers:",
    ]
    rule_lines: list[str] = [*routing["bootstrapRules"]]

    for entry in routing["rulesets"]:
        rid = entry["id"]
        policy = entry["policy"]
        meta = paths_map[rid]
        if "mihomo_rel" not in meta:
            continue
        mrel = meta["mihomo_rel"]
        behavior = meta["mihomo_behavior"]
        fmt = meta["mihomo_format"]
        ext = "mrs" if fmt == "mrs" else "yaml"
        url = f"{raw_base}/{mrel}"

        mihomo_lines.extend(
            [
                f"  {rid}:",
                "    type: http",
                f"    behavior: {behavior}",
                f"    format: {fmt}",
                f'    url: "{url}"',
                f"    path: ./ruleset/{rid}.{ext}",
                f"    interval: {interval}",
                f'    proxy: "{provider_proxy}"',
            ]
        )

        if entry.get("noResolve"):
            rule_lines.append(f"RULE-SET,{rid},{policy},no-resolve")
        else:
            rule_lines.append(f"RULE-SET,{rid},{policy}")

    rule_lines.append(routing["mihomoFallback"])
    mihomo_lines.append("rules:")
    for rl in rule_lines:
        mihomo_lines.append(f"  - {rl}")

    write_lf_text(ROOT / "generated" / "mihomo-routing.yaml", "\n".join(mihomo_lines) + "\n")


def verify_outputs(routing: dict, paths_map: dict[str, dict[str, str]]) -> None:
    print("Running verification checks...")

    # Validate groups.json and routing.json
    groups_data = json.loads((ROOT / "config" / "groups.json").read_text(encoding="utf-8"))
    assert len(groups_data["groups"]) == 18, f"Expected 18 groups, got {len(groups_data['groups'])}"

    # Check LF & non-empty across generated and rule files
    checked_yaml = 0
    for directory in (ROOT / "rules", ROOT / "generated", ROOT / "config"):
        for fpath in directory.rglob("*"):
            if fpath.is_dir():
                continue
            raw_bytes = fpath.read_bytes()
            assert len(raw_bytes) > 0, f"Empty file: {fpath}"
            if fpath.suffix in {".yaml", ".yml", ".list", ".domainset", ".conf", ".json"}:
                assert b"\r\n" not in raw_bytes, f"CRLF found in {fpath}"
            if fpath.suffix in {".yaml", ".yml"}:
                text = raw_bytes.decode("utf-8")
                if yaml is not None:
                    parsed = yaml.safe_load(text)
                    assert isinstance(parsed, dict), f"YAML root is not mapping in {fpath}"
                checked_yaml += 1

    # Verify generated/surge-rules.conf
    surge_text = (ROOT / "generated" / "surge-rules.conf").read_text(encoding="utf-8")
    surge_lines = [l for l in surge_text.splitlines() if l.strip() and not l.startswith("#")]
    assert surge_lines[-1] == routing["surgeFallback"], "Surge fallback line mismatch"
    for l in surge_lines:
        if l.startswith("DOMAIN-SET,"):
            assert ",no-resolve" not in l, f"Invalid no-resolve in Surge DOMAIN-SET: {l}"
        if l.startswith(("DOMAIN-SET,", "RULE-SET,")):
            url = l.split(",")[1]
            prefix = f"https://raw.githubusercontent.com/{routing['repo']}/{routing['branch']}/"
            assert url.startswith(prefix), f"External URL leaked into Surge config: {url}"
            rel = url[len(prefix) :]
            assert (ROOT / rel).exists(), f"Missing target file for Surge rule: {rel}"

    # Verify generated/mihomo-routing.yaml
    mihomo_text = (ROOT / "generated" / "mihomo-routing.yaml").read_text(encoding="utf-8")
    if yaml is not None:
        mdata = yaml.safe_load(mihomo_text)
        providers = mdata["rule-providers"]
        rules = mdata["rules"]
        assert rules[-1] == routing["mihomoFallback"], "Mihomo fallback line mismatch"
        prefix = f"https://raw.githubusercontent.com/{routing['repo']}/{routing['branch']}/"
        for pname, pcfg in providers.items():
            url = pcfg["url"]
            assert url.startswith(prefix), f"External URL leaked into Mihomo provider {pname}: {url}"
            rel = url[len(prefix) :]
            assert (ROOT / rel).exists(), f"Missing target file for Mihomo provider: {rel}"
        for rl in rules:
            if rl.startswith("RULE-SET,"):
                pname = rl.split(",")[1]
                assert pname in providers, f"Mihomo RULE-SET references undefined provider: {pname}"

    print(
        f"Verification passed: {len(paths_map)} rulesets synced, "
        f"{checked_yaml} YAML files validated (PyYAML={'yes' if yaml else 'no'})."
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Sync upstream rules and build Surge/Mihomo artifacts.")
    parser.add_argument("--verify", action="store_true", help="Verify generated files after build")
    args = parser.parse_args()

    routing = json.loads((ROOT / "config" / "routing.json").read_text(encoding="utf-8"))
    build_custom_rules()
    paths_map = sync_upstream_rulesets(routing)
    build_generated_routing(routing, paths_map)

    if args.verify:
        verify_outputs(routing, paths_map)
    return 0


if __name__ == "__main__":
    sys.exit(main())
