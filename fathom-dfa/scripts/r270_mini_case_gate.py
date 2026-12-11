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

"""The gate for the R270 mini-case suite.

The corpus run was stopped on purpose: a hundred thousand files tell you
that something broke, not where.  The mini-case suite answers the
smaller question instead - one snippet per rule, with the verdict the
rule intends and the verdict the engine produces both written down.

What this script adds on top of ``mvn test`` is the *baseline*.  The
suite prints how many cases are in which state, and this script refuses
to let that number move unnoticed:

* a case that turns from "as expected" into a gap or a false positive
  is a regression, and the gate says so;
* a case that turns the other way is progress, and the gate says that
  too - because a green gate that cannot tell an improvement from a
  case that quietly stopped running is not a gate.

Usage::

    python fathom-dfa/scripts/r270_mini_case_gate.py
    python fathom-dfa/scripts/r270_mini_case_gate.py --self-check
    python fathom-dfa/scripts/r270_mini_case_gate.py --update-baseline
"""
import io
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = r'D:\work\workspace\idea\engine\Fathom'
POM = os.path.join(ROOT, 'pom.xml')
BASELINE = os.path.join(ROOT, 'fathom-dfa', 'scripts',
                         'r270_mini_case_baseline.txt')
SUITE = os.path.join(ROOT, 'fathom-dfa', 'src', 'test', 'java', 'org',
                     'fathom', 'dfa', 'minicases', 'RuleMiniCases.java')

TEST_CLASSES = 'MiniCaseSuiteTest,SensitivityDimensionTest'

SUMMARY_RE = re.compile(
    r'MiniCaseSuite:\s*(\d+) cases,\s*(\d+) as-expected,\s*'
    r'(\d+) known-gaps,\s*(\d+) known-false-positives')
SUREFIRE_RE = re.compile(
    r'Tests run: (\d+), Failures: (\d+), Errors: (\d+), Skipped: (\d+)')

KEYS = ('cases', 'as-expected', 'known-gaps', 'known-false-positives')


def mvn_cmd():
    """The maven to use: the pinned one if it is there, else PATH."""
    for candidate in (r'D:\development\apache-maven-3.9.1\bin\mvn.cmd',
                      r'D:\development\apache-maven-3.9.6\bin\mvn.cmd'):
        if os.path.isfile(candidate):
            return [candidate]
    return ['mvn']


def run(cmd, timeout=1800):
    p = subprocess.run(cmd, cwd=ROOT, stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, shell=False, timeout=timeout)
    return p.returncode, p.stdout.decode('utf-8', errors='replace')


def read_baseline():
    """The recorded baseline; a missing key is an error, not a default."""
    out = {}
    with io.open(BASELINE, 'r', encoding='utf-8') as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            if '=' not in line:
                continue
            k, v = line.split('=', 1)
            out[k.strip()] = v.strip()
    missing = [k for k in KEYS if k not in out]
    if missing:
        raise SystemExit('baseline %s is missing %s' % (BASELINE, missing))
    return out


def write_baseline(values):
    header = io.open(BASELINE, 'r', encoding='utf-8').read().split('cases=')[0]
    body = ''.join('%s=%s\n' % (k, values[k]) for k in KEYS)
    with io.open(BASELINE, 'w', encoding='utf-8', newline='\n') as fh:
        fh.write(header + body)


def build():
    """Compile the working tree, including the tests."""
    rc, out = run(mvn_cmd() + ['-o', '-f', POM, '-pl', 'fathom-dfa', '-am',
                               '-DskipTests', 'test-compile'])
    if rc != 0:
        sys.stderr.write(out[-6000:])
        raise SystemExit('the build failed, rc=%d' % rc)
    return out


def run_suite():
    """Run the two test classes through surefire.

    The verdict is taken from surefire's own ``Tests run:`` line and
    from the summary the suite prints - not from the exit code: a
    broken command line also exits non-zero and would be mistaken for
    "the suite caught it".
    """
    rc, out = run(mvn_cmd() + ['-o', '-f', POM, '-pl', 'fathom-dfa', '-am',
                               'test', '-Dtest=' + TEST_CLASSES,
                               '-Dsurefire.failIfNoSpecifiedTests=false'])
    matches = SUREFIRE_RE.findall(out)
    summary = SUMMARY_RE.search(out)
    if not matches:
        sys.stderr.write(out[-6000:])
        raise SystemExit('could not read the surefire summary')
    n, f, e, s = matches[-1]
    counts = {'tests': int(n), 'failures': int(f), 'errors': int(e),
              'skipped': int(s)}
    values = None
    if summary:
        values = dict(zip(KEYS, (int(g) for g in summary.groups())))
    return rc, counts, values, out


def compare(values, baseline):
    """The differences between the measured values and the baseline."""
    diffs = []
    for k in KEYS:
        want = int(baseline[k])
        got = values[k]
        if want == got:
            continue
        if got > want:
            diffs.append('%s went UP: baseline %d, now %d '
                         '(a regression - a case left the expected state)'
                         % (k, want, got))
        else:
            diffs.append('%s went DOWN: baseline %d, now %d '
                         '(progress - record it deliberately with '
                         '--update-baseline)' % (k, want, got))
    return diffs


def self_check():
    """Prove the gate can go red, and for the right reason.

    The expectation of one case is flipped in the source, the suite is
    re-run, and the run has to fail.  Without this step a gate that is
    green for the wrong reason would look exactly like a gate that
    works.  The source is restored and compared byte for byte
    afterwards.
    """
    if not os.path.isfile(SUITE):
        raise SystemExit('missing %s' % SUITE)
    with io.open(SUITE, 'r', encoding='utf-8') as fh:
        original = fh.read()
    work = tempfile.mkdtemp(prefix='r270-mut-')
    backup = os.path.join(work, 'RuleMiniCases.java')
    shutil.copyfile(SUITE, backup)
    try:
        mutated = original.replace(
            'out.add(MiniCase.one("c369-report", "CWE-369",\n'
            '                DivideByZeroChecker.class,\n'
            '                "void f(void) { int z = 0; int y = 10 / z; }\\n",\n'
            '                "Division by potentially zero value"));',
            'out.add(MiniCase.two("c369-report", "CWE-369",\n'
            '                DivideByZeroChecker.class,\n'
            '                "void f(void) { int z = 0; int y = 10 / z; }\\n",\n'
            '                "Division by potentially zero value"));')
        if mutated == original:
            raise SystemExit('the self-check could not find the case to '
                             'mutate - the source shape changed')
        with io.open(SUITE, 'w', encoding='utf-8', newline='') as fh:
            fh.write(mutated)
        build()
        rc, counts, values, out = run_suite()
        red = counts['failures'] + counts['errors'] > 0
        print('  mutated case c369-report -> suite red : %s '
              '(failures=%d errors=%d)'
              % ('OK' if red else 'FAIL', counts['failures'], counts['errors']))
        if not red:
            sys.stderr.write(out[-4000:])
        with io.open(SUITE, 'w', encoding='utf-8', newline='') as fh:
            fh.write(original)
        build()
        rc, counts, values, out = run_suite()
        green = counts['failures'] == 0 and counts['errors'] == 0
        print('  source restored -> suite green       : %s '
              '(failures=%d errors=%d)'
              % ('OK' if green else 'FAIL', counts['failures'], counts['errors']))
        with io.open(SUITE, 'rb') as fh:
            restored = fh.read()
        with io.open(backup, 'rb') as fh:
            pristine = fh.read()
        identical = restored == pristine
        print('  source restored byte-exactly         : %s'
              % ('OK' if identical else 'FAIL'))
        return 0 if (red and green and identical) else 1
    finally:
        shutil.copyfile(backup, SUITE)
        shutil.rmtree(work, ignore_errors=True)


def main(argv):
    if '--self-check' in argv:
        print('self-check: the gate has to be able to go red')
        rc = self_check()
        print('SELF-CHECK %s' % ('PASSED' if rc == 0 else 'FAILED'))
        return rc

    baseline = read_baseline()
    build()
    rc, counts, values, out = run_suite()
    print('suite: tests=%d failures=%d errors=%d skipped=%d'
          % (counts['tests'], counts['failures'], counts['errors'],
             counts['skipped']))
    if counts['failures'] or counts['errors']:
        sys.stderr.write(out[-6000:])
        print('GATE FAILED: the suite itself is red')
        return 1
    if values is None:
        sys.stderr.write(out[-6000:])
        print('GATE FAILED: the suite did not print its summary')
        return 1
    for k in KEYS:
        print('  %-24s %s' % (k, values[k]))

    if '--update-baseline' in argv:
        write_baseline(values)
        print('baseline written to %s' % BASELINE)
        return 0

    diffs = compare(values, baseline)
    if diffs:
        for d in diffs:
            print('  ' + d)
        print('GATE FAILED: %d number(s) moved' % len(diffs))
        return 1
    print('GATE PASSED: the suite is green and no number moved')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
