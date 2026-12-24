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

"""Convert `[misra.foo]` to `[@misra.foo]` for family references
in match expressions (style rules)."""

import re
from pathlib import Path

FAMILIES = [
    "misra.compiler-extensions",
    "misra.deprecated-features",
    "misra.short-int-types",
    "misra.return-discard-allowed",
    "misra.terminating-functions",
    "misra.cstdlib-conversion",
    "misra.cstring-functions",
    "misra.dynamic-memory",
    "misra.advanced-memory",
    "misra.stdarg",
    "misra.signal-functions",
    "misra.cctype-functions",
    "misra.cstdio-io",
]


def fix_file(path: Path) -> None:
    raw = path.read_bytes()
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError:
        text = raw.decode('latin-1', errors='replace')

    for fam in FAMILIES:
        # Replace [fam] with [@fam] (only inside match bodies)
        text = text.replace(f"[{fam}]", f"[@{fam}]")
    path.write_text(text, encoding='utf-8')


if __name__ == '__main__':
    fix_file(Path("D:/work/workspace/idea/engine/Fathom/fathom-rules/src/main/resources/misra-cpp-2023/misra-cpp-2023-rules.properties"))
    print("done")
