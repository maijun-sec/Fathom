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

"""Fix the 12 remaining bad match expressions by replacing the body
of the `match { ... }` line directly."""

import re
from pathlib import Path

PATH = Path("D:/work/workspace/idea/engine/Fathom/fathom-rules/src/main/resources/misra-cpp-2023/misra-cpp-2023-rules.properties")

# Each value is a complete `match { body }` line (no trailing newline).
FIXES = {
    "MisraCpp_5_13_1": r'match { kind == "String" and rawSignature matches ".*\\\\[^\\\\\'abfnrtvxu0-7xu].*" }',
    "MisraCpp_5_13_7": r'match { kind == "String" and rawSignature matches "^(u8|u|U|L).*$" }',
    "MisraCpp_8_2_9": r'match { kind == "TypeIdExpression" }',
    "MisraCpp_10_1_1": r'match { kind == "ParameterDeclaration" }',
    "MisraCpp_18_3_3": r'match { ancestor.kind in ["Constructor", "Destructor"] }',
    "MisraCpp_19_0_1": r'match { kind == "PreprocessorDirective" }',
    "MisraCpp_19_1_3": r'match { kind == "PreprocessorIfDirective" }',
    "MisraCpp_19_2_1": r'match { file endWith ".h" or file endWith ".hpp" }',
    "MisraCpp_19_2_2": r'match { kind == "PreprocessorIncludeDirective" }',
    "MisraCpp_19_2_3": r'match { kind == "PreprocessorIncludeDirective" }',
    "MisraCpp_19_3_4": r'match { kind == "PreprocessorMacroDefinition" }',
    "MisraCpp_21_6_4": r'match { name in ["operator delete", "operator delete[]"] }',
}


def main() -> None:
    raw = PATH.read_bytes()
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError:
        text = raw.decode('latin-1', errors='replace')
    lines = text.splitlines()
    in_target = None
    for i, line in enumerate(lines):
        m = re.match(r'^style\s+(MisraCpp_\S+)\s*\{', line)
        if m:
            in_target = m.group(1)
            continue
        if in_target and line.strip() == '}':
            in_target = None
            continue
        if in_target in FIXES and line.lstrip().startswith('match {'):
            indent = line[:len(line) - len(line.lstrip())]
            lines[i] = indent + FIXES[in_target]
            print(f"  fixed {in_target}")
            in_target = None
    PATH.write_text('\n'.join(lines) + '\n', encoding='utf-8')
    print("done")


if __name__ == '__main__':
    main()
