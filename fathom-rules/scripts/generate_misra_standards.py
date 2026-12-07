#!/usr/bin/env python3
# Copyright (c) 2026 maijun
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.

"""Generate the MISRA C++:2023 standards-mapping file from
the existing rule files.

Output format is the flat form preferred for generated
mappings:

    # <rule-id>.<standard-id> = <section>
    MisraCpp_5_13_3.cwe            = 758
    MisraCpp_5_13_3.misra-cpp-2023 = 5.13.3

Each rule gets a `cwe` and a `misra-cpp-2023` line, derived
from the rule_id and the `cwe = "..."` field in the rule
file.

Run from the project root:

    python scripts/generate_misra_standards.py
"""

import re
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent

SRC_STYLE = PROJECT_ROOT / "fathom-style" / "src" / "main" / "resources" / "misra-cpp-2023-style-rules.properties"
SRC_FLOW  = PROJECT_ROOT / "fathom-dfa"   / "src" / "main" / "resources" / "misra-cpp-2023-flow-rules.properties"
DST       = PROJECT_ROOT / "fathom-rules" / "src" / "main" / "resources" / "misra-cpp-2023-standards.properties"


def parse_rule_blocks(text: str) -> dict:
    """Return {rule_id: cwe} for every rule block. Handles
    style / taint / flow blocks uniformly because they
    all support `cwe = "..."`."""
    out = {}
    rule_re = re.compile(r"^(?:style|taint|flow)\s+(\w+)\s*\{", re.MULTILINE)
    for m in rule_re.finditer(text):
        rule_id = m.group(1)
        body_start = m.end()
        depth = 1
        i = body_start
        while i < len(text) and depth > 0:
            c = text[i]
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    break
            elif c == '"' or c == "'":
                q = c
                i += 1
                while i < len(text) and text[i] != q:
                    if text[i] == "\\" and i + 1 < len(text):
                        i += 2
                    else:
                        i += 1
            i += 1
        body = text[body_start:i]
        cwe_m = re.search(r'^\s*cwe\s*=\s*"([^"]*)"', body, re.MULTILINE)
        if cwe_m:
            cwe = cwe_m.group(1).strip()
            if cwe:
                out[rule_id] = cwe
    return out


def id_to_section(rule_id: str) -> str:
    """MisraCpp_5_13_3 -> 5.13.3"""
    parts = rule_id.split("_")
    if parts[0] != "MisraCpp":
        return ""
    return ".".join(parts[1:])


def cwe_to_section(cwe: str) -> str:
    """CWE-758 -> 758"""
    if cwe.upper().startswith("CWE-"):
        return cwe[4:]
    return cwe


def main() -> None:
    style_pairs = parse_rule_blocks(SRC_STYLE.read_text(encoding="utf-8"))
    flow_pairs = parse_rule_blocks(SRC_FLOW.read_text(encoding="utf-8"))
    pairs = {**style_pairs, **flow_pairs}

    lines = [
        "# MISRA C++:2023 -> standards mapping.",
        "#",
        "# This file decouples the rule definition (how a rule fires)",
        "# from the standards the rule is associated with (which",
        "# normative document classifies it). The same rule can map",
        "# to multiple standards: a single rule can list more than",
        "# one CWE, or a CWE plus the MISRA section that originated it.",
        "#",
        "# Loaded by RuleStandardsRegistry; consumed by",
        "# MisraCpp2023StyleRuleSet / MisraCpp2023FlowRuleSet via",
        "# FindingEnricher.",
        "#",
        "# Flat form: <rule-id>.<standard-id> = <section>",
        "# Examples:",
        "#   MisraCpp_5_13_3.cwe            = 758",
        "#   MisraCpp_5_13_3.misra-cpp-2023 = 5.13.3",
        "",
    ]

    # Group by MISRA section so the file is easy to scan.
    grouped: dict = {}
    for rule_id, cwe in sorted(pairs.items()):
        section = id_to_section(rule_id)
        if not section:
            continue
        grouped.setdefault(section, []).append((rule_id, cwe))

    for section in sorted(grouped.keys()):
        rules = grouped[section]
        lines.append(f"# --- Section {section} ---")
        for rule_id, cwe in rules:
            lines.append(f"{rule_id}.cwe            = {cwe_to_section(cwe)}")
            lines.append(f"{rule_id}.misra-cpp-2023 = {section}")
        lines.append("")

    DST.parent.mkdir(parents=True, exist_ok=True)
    DST.write_text("\n".join(lines), encoding="utf-8")
    print(f"wrote {DST} with {len(pairs)} rule mappings ({len(grouped)} sections)")


if __name__ == "__main__":
    main()
