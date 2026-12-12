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

"""The Juliet gaps that are left, grouped by FLOW.

The Juliet drivers print the files they missed into the log under the
heading "False negatives (bad missed)".  This script turns that list into
a per-flow gap table, so the next round knows which flow to look at.

Why the flow number and not the file-name suffix
-------------------------------------------------
One flow has several spellings in the corpus.  Flow 83 of CWE-134 exists
as ``_83a.cpp`` (the combined file that carries the bad entry point), as
``_83_bad.cpp`` (the class on its own) and as ``_83_goodB2G.cpp`` /
``_83_goodG2B.cpp`` (the two fixed versions).  A suffix key sees only the
first spelling, so it undercounts every flow whose C++ half is split
across files.  The flow number is the one name all the spellings share.

Why a file that carries only a good entry point is not a gap
--------------------------------------------------------------
The runner scores such a file against the family's bad name, so an engine
that stays silent on it - which is the right behaviour - lands in the
"bad missed" list.  Those rows are a scoring artefact.  This script counts
them separately instead of counting them as misses.

Why the name "w32" is not deducted
----------------------------------
Earlier rounds deducted every file whose name contains "w32" as platform
noise.  That is not sound: in CWE-134 the "w32" variants call the
standard ``vsnprintf``, and measured on the baseline run 678 of the 820
"w32" files of that family are reported.  The name marks a variant of the
source, not an API the platform lacks.  This script therefore reports the
"w32" count as its own column and does not deduct it; the reader decides.

Usage::

    python fathom-dfa/scripts/juliet_flow_gaps.py --old-log old.log
    python fathom-dfa/scripts/juliet_flow_gaps.py --old-log old.log \
        --new-log new.log
"""
import argparse
import io
import os
import re
import sys
from collections import Counter, defaultdict

CORPUS = (r'D:\work\tools\testcase\Juliet_Test_Suite_v1.3_for_C_Cpp-master'
          r'\C\testcases')

FN_HEADER = re.compile(r'^False negatives \(bad missed\):')
RUNNING = re.compile(r'Running\s+(\S+)')
# _67a.c / _67b.c / _83a.cpp / _83_bad.cpp / _83_goodB2G.cpp
FLOW = re.compile(r'_(\d+)([a-z]?|_bad|_goodB2G|_goodG2B|_good)\.(?:c|cpp)$')

NOISE = 'w32'

TAINT_DRIVERS = ['JulietTestRunnerCwe78', 'JulietTestRunnerCwe134',
                 'JulietTestRunnerCwe36', 'JulietTestRunnerCwe23']

FAMILY = {
    'JulietTestRunnerCwe78': 'CWE78_OS_Command_Injection',
    'JulietTestRunnerCwe134': 'CWE134_Uncontrolled_Format_String',
    'JulietTestRunnerCwe36': 'CWE36_Absolute_Path_Traversal',
    'JulietTestRunnerCwe23': 'CWE23_Relative_Path_Traversal',
}


def fn_files(path):
    """The (driver, file) pairs the run reported as missed."""
    with io.open(path, 'r', encoding='utf-8', errors='replace') as fh:
        lines = fh.read().splitlines()
    out = []
    current = None
    in_fn = False
    for line in lines:
        m = RUNNING.search(line)
        if m:
            current = m.group(1)
        if FN_HEADER.match(line.strip()):
            in_fn = True
            continue
        if in_fn:
            s = line.strip()
            if s.startswith('===='):
                in_fn = False
                continue
            name = s.split(' ')[0]
            if name.endswith('.cpp') or name.endswith('.c'):
                out.append((current, name))
    return out


def corpus_counts(root):
    """(family dir, flow number) -> number of files in the corpus."""
    per = defaultdict(Counter)
    for dirpath, _dirnames, filenames in os.walk(root):
        family = ''
        for part in dirpath.split(os.sep):
            if part.startswith('CWE'):
                family = part
        if not family:
            continue
        for f in filenames:
            if not (f.endswith('.cpp') or f.endswith('.c')):
                continue
            m = FLOW.search(f)
            if m:
                per[family][m.group(1)] += 1
    return per


def misses(fn_list, driver):
    """flow -> (missed, good-only artefacts, w32-named)."""
    out = Counter()
    for d, n in fn_list:
        if d.rsplit('.', 1)[-1] != driver:
            continue
        m = FLOW.search(n)
        if not m:
            continue
        flow = m.group(1)
        if '_good' in m.group(2):
            out[(flow, 'good')] += 1
        else:
            out[(flow, 'missed')] += 1
            if NOISE in n:
                out[(flow, 'w32')] += 1
    return out


def table(fn_list, corpus):
    rows = []
    for driver in TAINT_DRIVERS:
        fam = FAMILY[driver]
        counts = corpus.get(fam, Counter())
        m = misses(fn_list, driver)
        for flow in sorted(counts, key=lambda v: (len(v), v)):
            rows.append((driver.replace('JulietTestRunner', ''), flow,
                         counts[flow],
                         m.get((flow, 'missed'), 0),
                         m.get((flow, 'good'), 0),
                         m.get((flow, 'w32'), 0)))
    return rows


HEAD = '%-7s %-5s %-7s %-8s %-10s %-7s'


def report(rows):
    print(HEAD % ('driver', 'flow', 'files', 'missed', 'good-only', 'w32'))
    for r in rows:
        if r[3] or r[4]:
            print(HEAD % r)
    gap = sum(r[3] for r in rows)
    print()
    print('flows with a gap: %d, gap: %d, good-only artefacts: %d, '
          'w32-named among them: %d'
          % (len([r for r in rows if r[3]]), gap,
             sum(r[4] for r in rows), sum(r[5] for r in rows)))


def compare(old_rows, new_rows):
    print(HEAD % ('driver', 'flow', 'files', 'old miss', 'new miss', 'w32'))
    print('%-7s %-5s %-7s %-9s %-9s %-7s %s'
          % ('', '', '', '', '', '', 'fixed'))
    for a, b in zip(old_rows, new_rows):
        if a[0] != b[0] or a[1] != b[1]:
            raise SystemExit('the two runs do not cover the same flows')
        if a[3] == b[3] and a[4] == b[4]:
            continue
        print('%-7s %-5s %-7d %-9d %-9d %-7d %d'
              % (a[0], a[1], a[2], a[3], b[3], a[5], a[3] - b[3]))
    print()
    old_gap = sum(r[3] for r in old_rows)
    new_gap = sum(r[3] for r in new_rows)
    print('gap: old %d -> new %d (%+d)'
          % (old_gap, new_gap, new_gap - old_gap))
    print('good-only artefacts: old %d -> new %d'
          % (sum(r[4] for r in old_rows), sum(r[4] for r in new_rows)))
    print('flows with a gap: old %d -> new %d'
          % (len([r for r in old_rows if r[3]]),
             len([r for r in new_rows if r[3]])))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--old-log', required=True,
                    help='the log of the run before the change')
    ap.add_argument('--new-log',
                    help='the log of the run after the change')
    ap.add_argument('--corpus', default=CORPUS,
                    help='the root of the Juliet corpus')
    args = ap.parse_args(argv)

    corpus = corpus_counts(args.corpus)
    old_rows = table(fn_files(args.old_log), corpus)
    if args.new_log:
        compare(old_rows, table(fn_files(args.new_log), corpus))
    else:
        report(old_rows)
    return 0


if __name__ == '__main__':
    sys.exit(main())
