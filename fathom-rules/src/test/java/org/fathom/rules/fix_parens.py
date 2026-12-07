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

"""Strip stray '(' and ')' from match { ... } blocks in a properties
file. The Fathom style-match DSL does not support parenthesised
grouping, so we remove them while preserving string literals."""

import re
import sys
from pathlib import Path


def strip_parens(s: str) -> str:
    out = []
    in_str = False
    quote = None
    i = 0
    while i < len(s):
        ch = s[i]
        if in_str:
            out.append(ch)
            if ch == '\\' and i + 1 < len(s):
                out.append(s[i + 1])
                i += 2
                continue
            if ch == quote:
                in_str = False
            i += 1
            continue
        if ch in ('"', "'"):
            in_str = True
            quote = ch
            out.append(ch)
            i += 1
            continue
        if ch in '()':
            i += 1
            continue
        out.append(ch)
        i += 1
    return ''.join(out)


def fix_file(path: Path) -> None:
    raw = path.read_bytes()
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError:
        text = raw.decode('latin-1', errors='replace')
    lines = text.splitlines(keepends=True)
    out = []
    for line in lines:
        m = re.match(r'^(\s*match\s*\{)(.*)(\}\s*)$', line.rstrip('\n'))
        if m:
            prefix, body, suffix = m.group(1), m.group(2), m.group(3)
            new_body = strip_parens(body)
            newline = '\n' if line.endswith('\n') else ''
            out.append(f"{prefix}{new_body}{suffix}{newline}")
        else:
            out.append(line)
    path.write_text(''.join(out), encoding='utf-8')


if __name__ == '__main__':
    fix_file(Path(sys.argv[1]))
    print("stripped parens in", sys.argv[1])
