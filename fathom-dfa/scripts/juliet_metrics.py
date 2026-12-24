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

"""Collect the per-CWE Juliet metrics out of the surefire reports (R619).

The Juliet drivers print their TP / FP / FN / TN breakdown on stdout;
surefire stores that stdout inside the XML report of the test class.
This script collects those blocks into one table, so a coverage report
can be rebuilt from the test run without re-running the corpus.

Usage::

    python fathom-dfa/scripts/juliet_metrics.py \
        --reports fathom-dfa/target/surefire-reports \
        [--tsv out.tsv] [--md out.md]

Metric conventions
------------------
The runner prints two ratios with names that do not match the standard
SAST vocabulary:

``Precision``
    ``(TP + TN) / (TP + FP + FN + TN)`` - i.e. an **accuracy**, not the
    usual ``TP / (TP + FP)``.
``Recall``
    ``TP / (TP + FN)`` - the standard recall.

This script keeps the runner's own numbers under their own names and
adds the standard ``precision = TP / (TP + FP)`` as ``Precision(std)``
so a report never has to guess which convention it is quoting.
"""
import argparse
import io
import os
import re
import sys
import xml.etree.ElementTree as ET

REPORTS = r'D:\work\workspace\idea\engine\Fathom\fathom-dfa\target\surefire-reports'

NUM = r'([0-9]+)'
PATTERNS = {
    'files': re.compile(r'Files total\s*:\s*' + NUM),
    'parse_fail': re.compile(r'Parse failed\s*:\s*' + NUM),
    'parsed': re.compile(r'Parsed\s*:\s*' + NUM),
    'unscored': re.compile(r'Unscored\s*:\s*' + NUM),
    'tp': re.compile(r'TP \(bad found\)\s*:\s*' + NUM),
    'fp': re.compile(r'FP \(good flagged\)\s*:\s*' + NUM),
    'fn': re.compile(r'FN \(bad missed\)\s*:\s*' + NUM),
    'tn': re.compile(r'TN \(good clean\)\s*:\s*' + NUM),
}
SLUG_RE = re.compile(r'Juliet (CWE\d+_[A-Za-z0-9_]+) — overall:')


def parse_report(path):
    try:
        tree = ET.parse(path)
    except ET.ParseError as e:
        sys.stderr.write('cannot parse %s: %s\n' % (path, e))
        return None
    root = tree.getroot()
    out = None
    for node in root.iter('system-out'):
        text = node.text or ''
        m = SLUG_RE.search(text)
        if not m:
            continue
        row = {'slug': m.group(1), 'class': root.get('name'),
               'time': float(root.get('time') or 0.0)}
        for key, pat in PATTERNS.items():
            mm = pat.search(text)
            row[key] = int(mm.group(1)) if mm else 0
        out = row
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--reports', default=REPORTS,
                    help='surefire report directory (default: %s)' % REPORTS)
    ap.add_argument('--tsv', help='write the table as TSV')
    ap.add_argument('--md', help='write the table as a markdown table')
    ap.add_argument('--only-generated', action='store_true',
                    help='restrict the table to the R619 generated drivers')
    args = ap.parse_args(argv)

    if not os.path.isdir(args.reports):
        sys.stderr.write('no surefire reports at: %s\n' % args.reports)
        return 2

    rows = []
    for name in sorted(os.listdir(args.reports)):
        if not (name.startswith('TEST-io.github.maijunsec.fathom.dfa.checkers.juliet.JulietTestRunner')
                and name.endswith('.xml')):
            continue
        row = parse_report(os.path.join(args.reports, name))
        if row is None:
            continue
        if args.only_generated:
            cls = row['class'].rsplit('.', 1)[-1]
            # The R619 generated drivers all carry the "Cwe<N>" shape and
            # are listed in the generator's manifest; the hand-written
            # ones are the pre-R619 set.
            if cls in PRE_EXISTING:
                continue
        rows.append(row)

    rows.sort(key=lambda r: r['slug'])

    def fmt(r):
        tp, fp, fn, tn = r['tp'], r['fp'], r['fn'], r['tn']
        total = tp + fp + fn + tn
        acc = 100.0 * (tp + tn) / total if total else 0.0
        rec = 100.0 * tp / (tp + fn) if (tp + fn) else 0.0
        pre = 100.0 * tp / (tp + fp) if (tp + fp) else 0.0
        return (r['slug'], r['files'], r['parse_fail'], r['unscored'],
                tp, fp, fn, tn, acc, rec, pre)

    header = ('CWE', 'files', 'parseFail', 'unscored', 'TP', 'FP', 'FN', 'TN',
              'Acc%(runner)', 'Recall', 'Precision(std)')

    if args.tsv:
        with io.open(args.tsv, 'w', encoding='utf-8', newline='\n') as fh:
            fh.write('\t'.join(header) + '\n')
            for r in rows:
                fh.write('\t'.join(str(v) for v in fmt(r)) + '\n')
        print('wrote %s' % args.tsv)
    if args.md:
        with io.open(args.md, 'w', encoding='utf-8', newline='\n') as fh:
            fh.write('| ' + ' | '.join(header) + ' |\n')
            fh.write('|' + '|'.join(['---'] * len(header)) + '|\n')
            for r in rows:
                vals = fmt(r)
                cells = [vals[0]] + [str(v) for v in vals[1:8]] + \
                        ['%.1f' % v for v in vals[8:]]
                fh.write('| ' + ' | '.join(cells) + ' |\n')
        print('wrote %s' % args.md)

    # Totals.
    tf = sum(r['files'] for r in rows)
    ttp = sum(r['tp'] for r in rows)
    tfp = sum(r['fp'] for r in rows)
    tfn = sum(r['fn'] for r in rows)
    ttn = sum(r['tn'] for r in rows)
    print('drivers reported : %d' % len(rows))
    print('files analysed   : %d' % tf)
    print('TP=%d FP=%d FN=%d TN=%d' % (ttp, tfp, tfn, ttn))
    total = ttp + tfp + tfn + ttn
    if total:
        print('accuracy (runner)= %.1f%%' % (100.0 * (ttp + ttn) / total))
        print('precision (std)  = %.1f%%' % (100.0 * ttp / (ttp + tfp)
                                              if (ttp + tfp) else 0.0))
        print('recall           = %.1f%%' % (100.0 * ttp / (ttp + tfn)
                                              if (ttp + tfn) else 0.0))
    return 0


# The 42 drivers that existed before R619 (hand written).
PRE_EXISTING = {
    'JulietTestRunner', 'JulietTestRunnerCwe114', 'JulietTestRunnerCwe121',
    'JulietTestRunnerCwe122', 'JulietTestRunnerCwe122S01',
    'JulietTestRunnerCwe122S05', 'JulietTestRunnerCwe124',
    'JulietTestRunnerCwe126', 'JulietTestRunnerCwe127',
    'JulietTestRunnerCwe127S01', 'JulietTestRunnerCwe134',
    'JulietTestRunnerCwe190', 'JulietTestRunnerCwe191',
    'JulietTestRunnerCwe23', 'JulietTestRunnerCwe242',
    'JulietTestRunnerCwe252', 'JulietTestRunnerCwe253',
    'JulietTestRunnerCwe259', 'JulietTestRunnerCwe321',
    'JulietTestRunnerCwe327', 'JulietTestRunnerCwe328',
    'JulietTestRunnerCwe338', 'JulietTestRunnerCwe36',
    'JulietTestRunnerCwe369', 'JulietTestRunnerCwe400',
    'JulietTestRunnerCwe401', 'JulietTestRunnerCwe404',
    'JulietTestRunnerCwe415', 'JulietTestRunnerCwe416',
    'JulietTestRunnerCwe457', 'JulietTestRunnerCwe561',
    'JulietTestRunnerCwe562', 'JulietTestRunnerCwe563',
    'JulietTestRunnerCwe590', 'JulietTestRunnerCwe606',
    'JulietTestRunnerCwe665', 'JulietTestRunnerCwe667',
    'JulietTestRunnerCwe676', 'JulietTestRunnerCwe680',
    'JulietTestRunnerCwe761', 'JulietTestRunnerCwe762',
    'JulietTestRunnerCwe78', 'JulietTestRunnerCwe789',
    'JulietTestRunnerCwe835', 'JulietTestRunnerCwe90',
}


if __name__ == '__main__':
    sys.exit(main())
