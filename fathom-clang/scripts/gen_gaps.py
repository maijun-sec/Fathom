#!/usr/bin/env python3
# -*- coding: utf-8 -*-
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

"""Generate the R618 gap list from a measured coverage matrix.

Usage::

    python fathom-clang/scripts/gen_gaps.py <matrix.tsv> [<matrix.tsv.detail.txt>] [-o gaps.tsv]

``matrix.tsv`` and ``matrix.tsv.detail.txt`` are written by the coverage
probe ``io.github.maijunsec.fathom.clang.R618FeatureMatrix``::

    java -cp ... io.github.maijunsec.fathom.clang.R618FeatureMatrix <out-dir>/matrix.tsv

The generated list names every construct that does not reach the tier
its manifest row declares, together with the measured reason.  It is
checked in, because the coverage gate
(``io.github.maijunsec.fathom.clang.R618SyntaxCoverageTest``) fails as soon as a
construct reaches the level above its recorded tier - so the list has to
be regenerated whenever the coverage changes, and every row has to stay
justified.

The reasons of the Clang backend are written by hand in ``CLANG_REASON``:
they are the interesting ones, and a parser diagnostic alone does not say
*why* the construct is out of reach.  The CDT rows carry the parser's own
diagnostic, because the reason there is always the same - CDT's GNU C++
parser does not know the construct.
"""
import io
import os
import re
import sys
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_OUT = os.path.abspath(os.path.join(
    HERE, '..', 'src', 'test', 'resources', 'io', 'github', 'maijunsec', 'fathom', 'clang',
    'features2', 'gaps.tsv'))

# The severity prefixes the translators put on their comments.  They are
# the same constants as ``TacBuilderContext.DEGRADED`` and
# ``TacBuilderContext.LIMITED``.
DEGRADED = 'degraded: '
LIMITED = 'limited: '

# The Clang gaps, with the reason each one was measured.
CLANG_REASON = {
    'C23.CONSTEXPR':
        "libclang 18.1.1 does not implement C23 constexpr objects: with "
        "-std=c23 (and with the c2x spelling) `constexpr int x = 1;` is "
        "rejected with 'unknown type name constexpr'",
    'C23.EMBED':
        "libclang 18.1.1 does not implement the C23 #embed directive: the "
        "preprocessor reports 'invalid preprocessing directive'",
    'C23.STATIC_COMPOUND_LITERAL':
        "libclang 18.1.1 does not implement C23 compound literals with a "
        "storage class: `(static int[]){1,2,3}` is a parse error, while the "
        "C99 spelling of the same construct parses",
    'CPP20.MODULE':
        "libclang cannot import a module from source: the module has to be "
        "built first (-fmodule-file=), which libclang does not do",
    'CPP20.SPACESHIP_BUILTIN':
        "the builtin three-way comparison needs the genuine <compare>: "
        "libclang rejects a modelled std::strong_ordering ('standard library "
        "implementation of std::strong_ordering is not supported; member "
        "'equal' is missing') even when it is spelled exactly like "
        "libstdc++'s, so only a user-written operator<=> is supported "
        "(CPP20.SPACESHIP)",
    'CPP23.IF_CONSTEVAL':
        "libclang 18.1.1 does not implement the C++23 `if consteval` "
        "statement ('expected ; after expression'); the c++2b spelling is "
        "rejected as well",
}


def comment_body(marker):
    """The comment a marker carries: the part after the function name.

    A marker is the function's name, a colon and the comment the
    translator emitted.  Only the comment says what the marker means —
    the function's name is source text.
    """
    i = marker.find(': ')
    return marker[i + 2:] if i >= 0 else marker


def is_degradation(marker):
    """True when the marker says a construct was not fully lowered.

    Kept in step with ``R618FeatureMatrix.isDegradation``.  The
    translator marks the comment itself (R247), so the judgement does
    not read prose: a source name may contain any word, and a method
    called ``unhandled_exception`` used to make its own entry comment
    look like a report of a loss.
    """
    return comment_body(marker).startswith(DEGRADED)


def without_severity(marker):
    """The marker without the severity prefix the translator put on it.

    The gap list says in words that a part of the construct was not
    lowered, so the prefix would only repeat it.
    """
    i = marker.find(': ')
    if i < 0:
        return marker
    body = marker[i + 2:]
    for prefix in (DEGRADED, LIMITED):
        if body.startswith(prefix):
            body = body[len(prefix):]
            break
    return marker[:i + 2] + body


def read_matrix(path):
    """The measured rows: feature id -> (std, clang status, cdt status)."""
    out = {}
    with io.open(path, encoding='utf-8', errors='replace') as fh:
        for line in fh:
            if line.startswith('#') or not line.strip():
                continue
            parts = line.rstrip('\n').split('\t')
            out[parts[0]] = (parts[1], parts[4], parts[5])
    return out


def read_detail(path):
    """feature id -> backend -> {'errors': [...], 'markers': [...]}."""
    out = {}
    current = None
    side = None
    with io.open(path, encoding='utf-8', errors='replace') as fh:
        for line in fh:
            m = re.match(r'^\[(GAP|ok|degraded)\]\s+(\S+)', line)
            if m:
                current = m.group(2)
                out[current] = {'clang': {'errors': [], 'markers': []},
                                'cdt': {'errors': [], 'markers': []}}
                side = None
                continue
            if current is None:
                continue
            s = line.strip()
            m = re.match(r'^(clang|cdt)\s+status=(\S+)', s)
            if m:
                side = m.group(1)
                continue
            if side is None:
                continue
            if s.startswith('! '):
                out[current][side]['errors'].append(s[2:])
            elif s.startswith('~ '):
                out[current][side]['markers'].append(s[2:])
    return out


HEADER = [
    '# R618: the constructs that do not reach their declared tier.',
    '#',
    '# Columns: id, backend, tier, reason.',
    '#   tier  - the highest level the construct may still reach:',
    '#            parse  the translation unit does not parse (level 0)',
    '#            none   a declared symbol never reaches the TAC (level 1)',
    '#            empty  the body of the function is empty (level 2)',
    '#            weak   a part of the construct is not lowered (level 3)',
    '#',
    '# The list is checked in, so every gap has to be justified - and the',
    '# gate fails as soon as a construct reaches the level above its tier,',
    '# which keeps the list from turning into a blanket suppression.',
    '#',
    '# Regenerate with:',
    '#   python fathom-clang/scripts/gen_gaps.py <matrix.tsv> [detail.txt]',
    '#',
]


def build_rows(matrix, detail):
    rows = []
    for fid in sorted(matrix):
        std, status_clang, status_cdt = matrix[fid]
        for side, status in (('clang', status_clang), ('cdt', status_cdt)):
            if status == 'OK':
                continue
            info = detail.get(fid, {}).get(side, {})
            errors = info.get('errors', [])
            markers = [m for m in info.get('markers', [])
                       if is_degradation(m)]
            if status == 'PARSE-FAIL':
                tier = 'parse'
                if side == 'clang':
                    reason = CLANG_REASON.get(fid)
                    if reason is None:
                        raise SystemExit('no hand-written reason for the '
                                         'clang gap ' + fid)
                else:
                    diag = errors[0] if errors else 'no diagnostic reported'
                    reason = ("CDT's GNU C++ parser does not know this "
                              "construct (%s): %s" % (std, diag))
            elif status == 'MISSING':
                tier = 'none'
                reason = ("the construct is translated, but a declared "
                          "symbol never reaches the TAC")
            elif status == 'EMPTY':
                tier = 'empty'
                reason = ("the construct is translated, but the body of the "
                          "function is empty")
            else:
                tier = 'weak'
                reason = ("the construct is translated, but a part of it is "
                          "not lowered: "
                          + (without_severity(markers[0]) if markers
                             else 'no marker'))
            rows.append((fid, side, tier, reason))
    rows.sort(key=lambda r: (r[1], r[0]))
    return rows


def main(argv):
    args = [a for a in argv[1:] if not a.startswith('-')]
    out_path = DEFAULT_OUT
    if '-o' in argv:
        out_path = argv[argv.index('-o') + 1]
        args = [a for a in args if a != out_path]
    if not args:
        print(__doc__)
        return 2
    matrix = read_matrix(args[0])
    detail = read_detail(args[1] if len(args) > 1
                          else args[0].replace('.tsv', '.detail.txt'))
    rows = build_rows(matrix, detail)
    with io.open(out_path, 'w', encoding='utf-8', newline='\n') as fh:
        for line in HEADER:
            fh.write(line + '\n')
        for fid, side, tier, reason in rows:
            fh.write('%s\t%s\t%s\t%s\n' % (fid, side, tier, reason))
    print('wrote %d gap rows to %s' % (len(rows), out_path))
    counts = Counter((r[1], r[2]) for r in rows)
    for key in sorted(counts):
        print('  %-6s %-6s %d' % (key[0], key[1], counts[key]))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
