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

"""Mutation test for the R619 Juliet coverage gate (R619).

A gate that is green proves nothing until you have seen it go red for
the right reason.  This script applies three mutations to the R619
artifacts, runs the *real* gate after each one, and asserts that the
gate catches it.  Afterwards every touched file is restored and its
sha256 is compared with the value recorded before the mutation.

Mutations
---------
M1 "missing driver"
    delete one generated driver class
    -> {@code R619RunnerCoverageTest} must FAIL (coverage invariant)
    -> {@code gen_juliet_runners.py --check} must FAIL (missing file)

    Note: the *compiled* class has to go as well.  The gate loads the
    drivers from {@code target/test-classes}, and maven's incremental
    compiler never deletes stale class files - so deleting only the
    .java would leave the gate green and the mutation would look like
    "the gate does not work" when in fact the driver still exists at
    runtime.

M2 "wrong slug"
    point one generated driver at a corpus directory that does not exist
    -> {@code R619RunnerCoverageTest} must FAIL (coverage + orphan
       invariant)

M3 "hand-edited driver"
    change the body of one generated driver without the generator
    -> {@code gen_juliet_runners.py --check} must FAIL (byte mismatch)

M4 "vacuous gate"
    neuter the gate itself (``assertTrue(uncovered.isEmpty())`` ->
    ``assertTrue(true)``) *while M1's deletion is still in place*
    -> the gate must now PASS, i.e. the original gate really was the
       thing that caught M1.  Without this step a gate that is green for
       the wrong reason would look identical to a gate that works.

Usage::

    python fathom-dfa/scripts/r619_gate_mutation.py
"""
import hashlib
import io
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = r'D:\work\workspace\idea\engine\Fathom'
JULIET_DIR = os.path.join(ROOT, 'fathom-dfa', 'src', 'test', 'java',
                          'io', 'github', 'maijunsec', 'fathom', 'dfa', 'checkers', 'juliet')
GATE = os.path.join(JULIET_DIR, 'R619RunnerCoverageTest.java')
GEN = os.path.join(ROOT, 'fathom-dfa', 'scripts', 'gen_juliet_runners.py')
MVN = r'D:\development\apache-maven-3.9.1\bin\mvn.cmd'
PY = os.path.join(ROOT, '.venv-clang', 'Scripts', 'python.exe')

# A generated driver that is cheap to re-run and easy to find.
VICTIM = 'JulietTestRunnerCwe15.java'


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as fh:
        h.update(fh.read())
    return h.hexdigest()


def run(cmd, cwd=None):
    p = subprocess.run(cmd, cwd=cwd, stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, shell=False, timeout=1800)
    return p.returncode, p.stdout.decode('utf-8', errors='replace')


def run_gate():
    """Run the JUnit gate; return (failures, output).

    The verdict is taken from surefire's own ``Tests run: N,
    Failures: M`` line - **not** from the maven exit code: a broken
    command line also exits non-zero and would be mistaken for "the
    gate caught it".
    """
    rc, out = run([MVN, '-o', '-f', os.path.join(ROOT, 'pom.xml'),
                    '-pl', 'fathom-dfa', 'test',
                    '-Dtest=R619RunnerCoverageTest',
                    '-Dsurefire.failIfNoSpecifiedTests=false'])
    m = re.findall(r'Tests run: (\d+), Failures: (\d+), Errors: (\d+)',
                   out)
    if not m:
        return None, out
    n, f, e = m[-1]
    return int(f) + int(e), out


def run_generator_check():
    rc, out = run([PY, GEN, '--check'])
    return rc, out


def restore(path, backup):
    shutil.copyfile(backup, path)


def main():
    victim = os.path.join(JULIET_DIR, VICTIM)
    for p in (GATE, victim, GEN):
        if not os.path.isfile(p):
            sys.stderr.write('missing file: %s\n' % p)
            return 2

    work = tempfile.mkdtemp(prefix='r619-mut-')
    backup_victim = os.path.join(work, VICTIM)
    backup_gate = os.path.join(work, 'R619RunnerCoverageTest.java')
    shutil.copyfile(victim, backup_victim)
    shutil.copyfile(GATE, backup_gate)
    digest_victim = sha256(victim)
    digest_gate = sha256(GATE)

    results = []
    try:
        # ── baseline: the gate must be green before any mutation ──
        failures, out = run_gate()
        if failures is None:
            sys.stderr.write('could not read the surefire summary\n')
            sys.stderr.write(out[-4000:])
            return 2
        results.append(('baseline (gate green)', failures == 0,
                        'Failures=%d' % failures))
        if failures != 0:
            sys.stderr.write('baseline gate is NOT green (Failures=%d)\n'
                             % failures)
            sys.stderr.write(out[-4000:])
            return 2

        # ── M1: delete one generated driver (source *and* class) ──
        os.remove(victim)
        victim_class = os.path.join(
            ROOT, 'fathom-dfa', 'target', 'test-classes',
            'io', 'github', 'maijunsec', 'fathom', 'dfa', 'checkers', 'juliet',
            'JulietTestRunnerCwe15.class')
        had_class = os.path.isfile(victim_class)
        if had_class:
            os.remove(victim_class)
        failures, out = run_gate()
        results.append(('M1 missing driver -> gate red', failures is not None
                        and failures > 0, 'Failures=%s' % failures))
        rc, gout = run_generator_check()
        results.append(('M1 missing driver -> generator --check red',
                        rc != 0, 'exit=%d' % rc))
        # ── M4: with M1 still in place, neuter the gate ──
        with io.open(GATE, 'r', encoding='utf-8') as fh:
            gate_src = fh.read()
        neutered = gate_src.replace(
            'assertTrue(uncovered.isEmpty(),',
            'assertTrue(true,')
        if neutered == gate_src:
            results.append(('M4 vacuous gate', False,
                            'could not patch the gate source'))
        else:
            with io.open(GATE, 'w', encoding='utf-8', newline='') as fh:
                fh.write(neutered)
            failures, out = run_gate()
            results.append(('M4 vacuous gate -> gate no longer red',
                            failures is not None and failures == 0,
                            'Failures=%s' % failures))
        restore(GATE, backup_gate)
        # ── M2: the driver points at a corpus directory that is not there ──
        with io.open(backup_victim, 'r', encoding='utf-8') as fh:
            src = fh.read()
        broken = src.replace('CWE15_External_Control_of_System_or_'
                              'Configuration_Setting',
                              'CWE9999_Not_A_Real_Corpus_Directory')
        if broken == src:
            results.append(('M2 wrong slug -> gate red', False,
                            'could not patch the slug'))
        else:
            with io.open(victim, 'w', encoding='utf-8', newline='') as fh:
                fh.write(broken)
            failures, out = run_gate()
            results.append(('M2 wrong slug -> gate red',
                            failures is not None and failures > 0,
                            'Failures=%s' % failures))
        restore(victim, backup_victim)
        # ── M3: hand-edited generated driver ──
        with io.open(backup_victim, 'r', encoding='utf-8') as fh:
            src = fh.read()
        edited = src.replace('protected String cweSlug()',
                              'protected String cweSlug() /* hand edited */')
        with io.open(victim, 'w', encoding='utf-8', newline='') as fh:
            fh.write(edited)
        rc, gout = run_generator_check()
        results.append(('M3 hand-edited driver -> generator --check red',
                        rc != 0, 'exit=%d' % rc))
        restore(victim, backup_victim)
    finally:
        restore(GATE, backup_gate)
        restore(victim, backup_victim)
        shutil.rmtree(work, ignore_errors=True)

    # ── restore verification ──
    ok_restore = (sha256(victim) == digest_victim
                  and sha256(GATE) == digest_gate)
    results.append(('files restored byte-exactly', ok_restore,
                    'victim=%s gate=%s' % (sha256(victim)[:12],
                                           sha256(GATE)[:12])))

    print()
    width = max(len(r[0]) for r in results)
    failed = 0
    for name, ok, detail in results:
        print('  %-*s  %-4s  %s' % (width, name, 'OK' if ok else 'FAIL',
                                     detail))
        if not ok:
            failed += 1
    print()
    if failed:
        print('MUTATION TEST FAILED: %d of %d expectations not met'
              % (failed, len(results)))
        return 1
    print('MUTATION TEST PASSED: %d expectations met' % len(results))
    return 0


if __name__ == '__main__':
    sys.exit(main())
