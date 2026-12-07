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

"""Juliet corpus coverage census (R619).

For every CWE directory of the Juliet Test Suite v1.3 this script reports

  * how many test files the *runners* would actually analyse (the same
    filter the runner applies: recursive walk, ``.c`` / ``.cpp`` only,
    minus Juliet's own driver files),
  * whether a dedicated runner class exists in ``fathom-dfa``,
  * whether the sources use the Juliet ``bad`` / ``good`` entry-point
    convention (which is what a runner has to match to score anything).

The output is the input for the coverage claim in
``fathom-dfa/docs/R619-JULIET-RUNNER-COMPLETION-2026-11-17.md``.

Usage::

    python fathom-dfa/scripts/juliet_census.py [-o out.json] [--text out.txt]

The file filter mirrors ``AbstractJulietTestRunner#runJulietCwe`` exactly,
so the "files" column here is the number the runner reports as
``Files total``.

Design notes
------------
* The *file count* is computed from the directory walk alone (no file is
  opened). That keeps the coverage arithmetic independent of I/O latency
  and of how long a file takes to read.
* The *bad/good probe* has to read the sources, so it runs on a thread
  pool: the corpus is ~100k files and the scan is I/O bound.
"""
import argparse
import io
import json
import os
import re
import sys
from concurrent.futures import ThreadPoolExecutor

JULIET = r'D:\work\tools\testcase\Juliet_Test_Suite_v1.3_for_C_Cpp-master\C\testcases'
RUNNERS = (r'D:\work\workspace\idea\engine\Fathom\fathom-dfa\src\test\java'
           r'\org\fathom\dfa\checkers\juliet')

# The driver files the runner skips (Juliet's own per-CWE harness).
DRIVER_FILES = {
    'main.cpp', 'main_linux.cpp', 'testcases.h',
    'io.c', 'io.cpp', 'std_thread.c', 'std_thread.h',
}

# A Juliet test case declares a `bad` and a `good` entry point.
# The runner harvests these with a stem+suffix split, so the census uses
# the same shape: `<stem>_<NN><letter?>_<kind>(`.
SIG_RE = re.compile(r'(CWE\d+_\w+?)_(\d+)([a-z]?)_?(\w*)\s*\(')
SHORT_RE = re.compile(
    r'(?:static\s+)?(?:void|int|char|size_t|wchar_t|long|unsigned)'
    r'(?:\s*\*)?\s+([A-Za-z0-9_]+)\s*\(')

# Only the head of a file is needed to spot the entry points: Juliet puts
# the includes and the comment banner first, then the entry point.
READ_CAP = 64 * 1024


def runner_classes():
    """Map CWE number -> the runner class files that cover it."""
    out = {}
    if not os.path.isdir(RUNNERS):
        return out
    for name in os.listdir(RUNNERS):
        m = re.match(r'JulietTestRunnerCwe(\d+)\.java$', name)
        if m:
            out.setdefault(int(m.group(1)), []).append(name)
        elif name == 'JulietTestRunner.java':
            # The CWE-476 driver predates the per-CWE naming scheme.
            out.setdefault(476, []).append(name)
    return out


def cwe_number(slug):
    m = re.match(r'CWE(\d+)_', slug)
    return int(m.group(1)) if m else None


def walk_cwe(root):
    """Return (runner-eligible files, sub-directory names)."""
    files = []
    subdirs = []
    for dirpath, dirnames, filenames in os.walk(root):
        rel = os.path.relpath(dirpath, root)
        if rel != '.':
            subdirs.append(rel.replace('\\', '/'))
        for fn in filenames:
            low = fn.lower()
            if low in DRIVER_FILES:
                continue
            if low.endswith('.c') or low.endswith('.cpp'):
                files.append(os.path.join(dirpath, fn))
    return files, sorted(subdirs)


def probe_file(path):
    """Return (has_bad, has_good) for one source file."""
    try:
        with io.open(path, encoding='utf-8', errors='replace') as fh:
            text = fh.read(READ_CAP)
    except OSError:
        return (False, False)
    has_bad = has_good = False
    for m in SIG_RE.finditer(text):
        kind = m.group(4)
        if kind == 'bad':
            has_bad = True
        elif kind.startswith('good'):
            has_good = True
    if not (has_bad and has_good):
        for m in SHORT_RE.finditer(text):
            n = m.group(1)
            if n == 'bad' or n.endswith('_bad'):
                has_bad = True
            elif n == 'good' or '_good' in n or n.startswith('good'):
                has_good = True
    return (has_bad, has_good)


def scan_cwe(slug):
    """Count the runner-eligible files and look for bad/good entries."""
    root = os.path.join(JULIET, slug)
    files, subdirs = walk_cwe(root)
    has_bad = has_good = 0
    if files:
        with ThreadPoolExecutor(max_workers=16) as pool:
            for b, g in pool.map(probe_file, files):
                has_bad += 1 if b else 0
                has_good += 1 if g else 0
    return files, subdirs, has_bad, has_good


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('-o', '--json', help='write the census as JSON')
    ap.add_argument('--text', help='write a human-readable table')
    args = ap.parse_args(argv)

    if not os.path.isdir(JULIET):
        sys.stderr.write('Juliet corpus not found at: %s\n' % JULIET)
        return 2

    runners = runner_classes()
    rows = []
    for slug in sorted(os.listdir(JULIET)):
        d = os.path.join(JULIET, slug)
        if not os.path.isdir(d):
            continue
        n = cwe_number(slug)
        files, subdirs, has_bad, has_good = scan_cwe(slug)
        rows.append({
            'slug': slug,
            'cwe': n,
            'files': len(files),
            'subdirs': subdirs,
            'has_bad': has_bad,
            'has_good': has_good,
            'runner': sorted(runners.get(n, [])) if n is not None else [],
        })

    covered = [r for r in rows if r['runner']]
    missing = [r for r in rows if not r['runner']]
    total_files = sum(r['files'] for r in rows)
    covered_files = sum(r['files'] for r in covered)
    missing_files = sum(r['files'] for r in missing)

    print('CWE directories      : %d' % len(rows))
    print('test files (runner)  : %d' % total_files)
    print('with a runner        : %d dirs / %d files (%.2f%%)'
          % (len(covered), covered_files,
             100.0 * covered_files / total_files if total_files else 0.0))
    print('without a runner     : %d dirs / %d files (%.2f%%)'
          % (len(missing), missing_files,
             100.0 * missing_files / total_files if total_files else 0.0))
    print('missing CWE numbers  : %s'
          % ','.join(str(r['cwe']) for r in missing if r['cwe'] is not None))
    print()
    print('%-52s %7s %8s %8s  %s' % ('slug', 'files', 'has_bad', 'has_good', 'runner'))
    for r in sorted(rows, key=lambda x: (bool(x['runner']), x['slug'])):
        print('%-52s %7d %8d %8d  %s'
              % (r['slug'], r['files'], r['has_bad'], r['has_good'],
                 ','.join(r['runner']) or '-'))

    if args.json:
        with io.open(args.json, 'w', encoding='utf-8', newline='\n') as fh:
            json.dump(rows, fh, ensure_ascii=False, indent=1)
        print('\nwrote %s' % args.json)
    if args.text:
        with io.open(args.text, 'w', encoding='utf-8', newline='\n') as fh:
            for r in rows:
                fh.write('%s\t%d\t%d\t%d\t%s\t%s\n'
                         % (r['slug'], r['files'], r['has_bad'], r['has_good'],
                            ','.join(r['runner']) or '-',
                            ','.join(r['subdirs']) or '-'))
        print('wrote %s' % args.text)
    return 0


if __name__ == '__main__':
    sys.exit(main())
