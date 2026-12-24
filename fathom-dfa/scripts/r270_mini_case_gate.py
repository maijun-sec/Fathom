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
# copies of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.

"""The gate for the mini-case suite.

The corpus run was stopped on purpose: a hundred thousand files tell you
that something broke, not where.  The mini-case suite answers the
smaller question instead - one snippet per rule and per capability, with
the verdict the rule intends and the verdict the engine produces both
written down.

What this script adds on top of ``mvn test`` is the *baseline*.  The
baseline is an inventory, not four numbers:

* a case that turns from "as expected" into a gap or a false positive
  is a regression, and the gate says so;
* a case that turns the other way is progress, and the gate says that
  too - because a green gate that cannot tell an improvement from a
  case that quietly stopped running is not a gate;
* a case that is gone is a regression, even though the four summary
  numbers may not have moved at all;
* a case that was added, or whose expectation was changed, has to be
  recorded deliberately - otherwise the next reader cannot tell an
  improvement from a case that quietly changed its question.

The four summary numbers are kept as well, and they are checked against
the inventory: a baseline whose two halves disagree is a corrupt
baseline, and that has to be an error rather than a default.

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
SUITE = os.path.join(ROOT, 'fathom-dfa', 'src', 'test', 'java', 'io', 'github', 'maijunsec', 'fathom', 'dfa', 'minicases', 'RuleMiniCases.java')

TEST_CLASSES = 'MiniCaseSuiteTest,SensitivityDimensionTest,PointingCapabilityTest'

SUMMARY_RE = re.compile(
    r'MiniCaseSuite:\s*(\d+) cases,\s*(\d+) as-expected,\s*'
    r'(\d+) known-gaps,\s*(\d+) known-false-positives')
CASE_RE = re.compile(r'MiniCaseCase:\s*(\S+)\s+(\S+)\s+(\d+)')
SUREFIRE_RE = re.compile(
    r'Tests run: (\d+), Failures: (\d+), Errors: (\d+), Skipped: (\d+)')

KEYS = ('cases', 'as-expected', 'known-gaps', 'known-false-positives')

AS_EXPECTED = 'AS_EXPECTED'
KNOWN_GAP = 'KNOWN_GAP'
KNOWN_FALSE_POSITIVE = 'KNOWN_FALSE_POSITIVE'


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


def read_baseline(require_inventory=True):
    """The recorded baseline; a missing key is an error, not a default.

    Returns ``(counts, cases)`` where ``counts`` maps the four summary
    keys to their recorded value and ``cases`` maps a case id to its
    ``(verdict, expected findings)`` pair.
    """
    counts = {}
    cases = {}
    with io.open(BASELINE, 'r', encoding='utf-8') as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            if line.startswith('case='):
                parts = line[len('case='):].split()
                if len(parts) != 3:
                    raise SystemExit('malformed case line in %s: %r'
                                     % (BASELINE, line))
                cases[parts[0]] = (parts[1], int(parts[2]))
                continue
            if '=' not in line:
                continue
            k, v = line.split('=', 1)
            counts[k.strip()] = v.strip()
    missing = [k for k in KEYS if k not in counts]
    if missing:
        raise SystemExit('baseline %s is missing %s' % (BASELINE, missing))
    if not cases:
        if require_inventory:
            raise SystemExit('baseline %s has no case inventory' % BASELINE)
        return counts, cases
    # The two halves of the baseline have to agree with each other, or
    # the file is corrupt and every comparison against it is about
    # nothing.
    derived = counts_of(cases)
    for k in KEYS:
        if int(counts[k]) != derived[k]:
            raise SystemExit(
                'baseline %s is inconsistent: %s says %s but its inventory '
                'holds %d' % (BASELINE, k, counts[k], derived[k]))
    return counts, cases


def counts_of(cases):
    """The four summary numbers of an inventory."""
    gaps = sum(1 for v, _ in cases.values() if v == KNOWN_GAP)
    fps = sum(1 for v, _ in cases.values() if v == KNOWN_FALSE_POSITIVE)
    return {'cases': len(cases),
            'as-expected': len(cases) - gaps - fps,
            'known-gaps': gaps,
            'known-false-positives': fps}


def write_baseline(counts, cases):
    with io.open(BASELINE, 'r', encoding='utf-8') as fh:
        header = fh.read().split('cases=')[0]
    body = ''.join('%s=%s\n' % (k, counts[k]) for k in KEYS)
    body += ''.join('case=%s %s %d\n' % (cid, cases[cid][0], cases[cid][1])
                    for cid in sorted(cases))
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
    """Run the test classes through surefire.

    The verdict is taken from surefire's own ``Tests run:`` line and
    from the summary the suite prints - not from the exit code: a
    broken command line also exits non-zero and would be mistaken for
    "the suite caught something".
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
    cases = {}
    for cid, verdict, nfind in CASE_RE.findall(out):
        cases[cid] = (verdict, int(nfind))
    return rc, counts, values, cases, out


def verdict_direction(old, new):
    """How a verdict change reads: a regression, a progress, or a change.

    Moving to ``AS_EXPECTED`` is progress; moving away from it is a
    regression.  Between the two "not what the rule intends" states the
    change is neither - the weakness is still there, it is just a
    different one.
    """
    if old == new:
        return 'same'
    if new == AS_EXPECTED:
        return 'progress'
    if old == AS_EXPECTED:
        return 'regression'
    return 'change'


def compare(cases, base_cases):
    """The differences between the measured inventory and the baseline."""
    diffs = []
    for cid in sorted(base_cases):
        old_verdict, old_n = base_cases[cid]
        if cid not in cases:
            diffs.append('case %s is gone (it was %s with %d finding(s)) - '
                         'a case that quietly stopped running'
                         % (cid, old_verdict, old_n))
            continue
        new_verdict, new_n = cases[cid]
        direction = verdict_direction(old_verdict, new_verdict)
        if new_verdict != old_verdict:
            diffs.append('case %s changed its verdict: %s -> %s (%s)'
                         % (cid, old_verdict, new_verdict, direction))
        if new_n != old_n:
            diffs.append('case %s changed its expectation: %d -> %d '
                         'finding(s)' % (cid, old_n, new_n))
    added = [cid for cid in sorted(cases) if cid not in base_cases]
    if added:
        diffs.append('%d case(s) were added and have to be recorded '
                     'deliberately: %s' % (len(added), ', '.join(added)))
    return diffs


def self_check():
    """Prove the gate can go red, and for the right reason.

    Two things have to be able to go red.  The suite itself: the
    expectation of one case is flipped in the source, the suite is
    re-run, and the run has to fail.  And the comparison: the inventory
    of the baseline is doctored - a case is taken away, a verdict is
    turned, an expectation is moved - and the comparison has to report
    every one of them.  Without this step a gate that is green for the
    wrong reason would look exactly like a gate that works.
    """
    if not os.path.isfile(SUITE):
        raise SystemExit('missing %s' % SUITE)
    # newline='' keeps the line endings as they are.  The default
    # universal newlines would turn a CRLF file into an LF one on the
    # way out, and the "restored byte-exactly" check below would then
    # fail for a reason that has nothing to do with the gate.
    with io.open(SUITE, 'r', encoding='utf-8', newline='') as fh:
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
        rc, counts, values, cases, out = run_suite()
        red = counts['failures'] + counts['errors'] > 0
        print('  mutated case c369-report -> suite red : %s '
              '(failures=%d errors=%d)'
              % ('OK' if red else 'FAIL', counts['failures'], counts['errors']))
        if not red:
            sys.stderr.write(out[-4000:])
        with io.open(SUITE, 'w', encoding='utf-8', newline='') as fh:
            fh.write(original)
        build()
        rc, counts, values, cases, out = run_suite()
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

        # The comparison itself has to be able to go red.  The two sides
        # are not the same: the baseline is what should be there, and
        # the measurement is what is there.
        ok = True
        if not cases:
            print('  the suite printed no inventory      : FAIL')
            ok = False
        else:
            base = dict(cases)
            # A case that stopped running: it is in the baseline and
            # not in the measurement.
            measured = dict(base)
            removed = sorted(measured)[0]
            del measured[removed]
            diffs = compare(measured, base)
            hit = any('is gone' in d for d in diffs)
            print('  a case that stopped running          : %s (%s)'
                  % ('OK' if hit else 'FAIL', removed))
            ok = ok and hit

            # A case that was added: it is in the measurement and not
            # in the baseline.
            measured = dict(base)
            measured['a-case-that-does-not-exist'] = (AS_EXPECTED, 0)
            diffs = compare(measured, base)
            hit = any('were added' in d for d in diffs)
            print('  a case that was added                : %s'
                  % ('OK' if hit else 'FAIL'))
            ok = ok and hit

            doctored = dict(base)
            cid = sorted(base)[0]
            verdict, n = base[cid]
            doctored[cid] = (KNOWN_GAP if verdict != KNOWN_GAP
                             else AS_EXPECTED, n)
            diffs = compare(cases, doctored)
            hit = any('changed its verdict' in d for d in diffs)
            print('  a verdict turned in the baseline    : %s (%s)'
                  % ('OK' if hit else 'FAIL', cid))
            ok = ok and hit

            doctored = dict(base)
            doctored[cid] = (verdict, n + 1)
            diffs = compare(cases, doctored)
            hit = any('changed its expectation' in d for d in diffs)
            print('  an expectation moved in the baseline: %s'
                  % ('OK' if hit else 'FAIL'))
            ok = ok and hit

            diffs = compare(cases, base)
            if diffs:
                print('  the unchanged baseline compares clean: FAIL')
                for d in diffs:
                    print('    ' + d)
                ok = False
            else:
                print('  the unchanged baseline compares clean: OK')
        return 0 if (red and green and identical and ok) else 1
    finally:
        shutil.copyfile(backup, SUITE)
        shutil.rmtree(work, ignore_errors=True)


def main(argv):
    if '--self-check' in argv:
        print('self-check: the gate has to be able to go red')
        rc = self_check()
        print('SELF-CHECK %s' % ('PASSED' if rc == 0 else 'FAILED'))
        return rc

    updating = '--update-baseline' in argv
    base_counts, base_cases = read_baseline(require_inventory=not updating)
    build()
    rc, counts, values, cases, out = run_suite()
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
    if not cases:
        sys.stderr.write(out[-6000:])
        print('GATE FAILED: the suite did not print its inventory')
        return 1
    for k in KEYS:
        print('  %-24s %s' % (k, values[k]))

    # The summary and the inventory are two readings of the same run.
    # If they disagree, one of them is wrong and a comparison against
    # either is about nothing.
    derived = counts_of(cases)
    mismatched = [k for k in KEYS if derived[k] != values[k]]
    if mismatched:
        print('GATE FAILED: the summary and the inventory disagree on %s'
              % ', '.join(mismatched))
        return 1

    if '--update-baseline' in argv:
        write_baseline(values, cases)
        print('baseline written to %s' % BASELINE)
        return 0

    diffs = compare(cases, base_cases)
    if diffs:
        for d in diffs:
            print('  ' + d)
        print('GATE FAILED: %d difference(s) against the baseline'
              % len(diffs))
        return 1
    print('GATE PASSED: the suite is green and nothing moved')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
