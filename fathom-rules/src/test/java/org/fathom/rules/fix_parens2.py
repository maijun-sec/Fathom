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

"""More aggressive paren stripper. Targets every 'match {' line and
removes ( and ) outside of string literals regardless of the
rest of the file's state."""

import re
from pathlib import Path

PATH = Path("D:/work/workspace/idea/engine/Fathom/fathom-rules/src/main/resources/misra-cpp-2023/misra-cpp-2023-rules.properties")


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


def main() -> None:
    raw = PATH.read_bytes()
    text = raw.decode('utf-8', errors='replace')
    lines = text.splitlines(keepends=True)
    out = []
    for line in lines:
        # Find "match {" anywhere on the line; if present, strip
        # parens from everything after it up to the closing brace
        # (which we assume is on the same line, since the DSL
        # renders one-line match bodies).
        idx = line.find("match {")
        if idx >= 0:
            close = line.rfind('}')
            if close > idx:
                head = line[:idx + len("match {")]
                body = line[idx + len("match {"):close]
                tail = line[close:]
                new_body = strip_parens(body)
                out.append(head + new_body + tail)
                continue
        out.append(line)
    PATH.write_text(''.join(out), encoding='utf-8')
    print("done")


if __name__ == '__main__':
    main()
