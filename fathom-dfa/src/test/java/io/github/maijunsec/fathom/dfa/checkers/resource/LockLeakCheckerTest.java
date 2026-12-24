/*
 * Copyright (c) 2026 maijun
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */
package io.github.maijunsec.fathom.dfa.checkers.resource;

import java.util.List;

import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import io.github.maijunsec.fathom.dfa.checkers.DefaultCheckerRegistry;

/**
 * R136: LockLeakChecker unit tests. Locks the
 * Acquire / Release imbalance invariant in three
 * scenarios:
 * <ol>
 *   <li>bare acquire without release — flagged as CWE-667.</li>
 *   <li>acquire + release (balanced) — no finding.</li>
 *   <li>release without acquire — flagged as CWE-832.</li>
 * </ol>
 */
public class LockLeakCheckerTest {

    private static List<Finding> run(String src) {
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(new TacBuilder().build(TacDemo.parse(src)), "test.c");
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store,
                DefaultCheckerRegistry.of(LockLeakChecker.class), reporter);
        engine.run();
        return reporter.findings();
    }

    @Test
    void bareAcquireIsFlagged() {
        // stdThreadLockAcquire but no Release — classic CWE-667
        // lock leak.
        String src = ""
                + "typedef void* stdThreadLock;\n"
                + "void stdThreadLockAcquire(stdThreadLock l);\n"
                + "void stdThreadLockRelease(stdThreadLock l);\n"
                + "void bad() {\n"
                + "    stdThreadLock l = (stdThreadLock)0;\n"
                + "    stdThreadLockAcquire(l);\n"
                + "    /* no release */\n"
                + "}\n";
        List<Finding> findings = run(src);
        assertEquals(1, findings.size(),
                "expected 1 finding (CWE-667 lock leak); got " + findings);
        Finding f = findings.get(0);
        assertTrue(f.message().contains("CWE-667"),
                "expected CWE-667 message; got: " + f);
        assertTrue(f.message().contains("acquire"),
                "expected message to mention acquire; got: " + f);
    }

    @Test
    void balancedAcquireReleaseIsClean() {
        // Acquire + Release on the same lock → no finding.
        String src = ""
                + "typedef void* stdThreadLock;\n"
                + "void stdThreadLockAcquire(stdThreadLock l);\n"
                + "void stdThreadLockRelease(stdThreadLock l);\n"
                + "void good() {\n"
                + "    stdThreadLock l = (stdThreadLock)0;\n"
                + "    stdThreadLockAcquire(l);\n"
                + "    stdThreadLockRelease(l);\n"
                + "}\n";
        List<Finding> findings = run(src);
        assertEquals(0, findings.size(),
                "expected no findings (balanced); got: " + findings);
    }

    @Test
    void releaseWithoutAcquireIsFlagged() {
        // Release without a matching Acquire in the same
        // function — CWE-832 (Unlock of Resource That is
        // Not Locked).
        String src = ""
                + "typedef void* stdThreadLock;\n"
                + "void stdThreadLockAcquire(stdThreadLock l);\n"
                + "void stdThreadLockRelease(stdThreadLock l);\n"
                + "void bad() {\n"
                + "    stdThreadLock l = (stdThreadLock)0;\n"
                + "    stdThreadLockRelease(l);\n"
                + "}\n";
        List<Finding> findings = run(src);
        assertEquals(1, findings.size(),
                "expected 1 finding (CWE-832 unlock w/o acquire); got: " + findings);
        Finding f = findings.get(0);
        assertTrue(f.message().contains("CWE-832"),
                "expected CWE-832 message; got: " + f);
    }
}
