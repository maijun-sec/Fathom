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
package io.github.maijunsec.fathom.dfa.checkers;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.checkers.resource.LockOrderChecker;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

/**
 * R311: the lock-order (AB-BA deadlock) checker.
 *
 * <p>The checker is ported from Plumb's {@code DeadlockChecker} and its
 * {@code LockIdentity} helper; these cases pin the C/C++ shape of the
 * port:</p>
 *
 * <ul>
 *   <li>two functions that acquire the same two locks in <b>opposite</b>
 *       orders are reported;</li>
 *   <li>the same two functions with a <b>consistent</b> order are
 *       silent - the control group;</li>
 *   <li>a single function that locks and unlocks in a consistent order
 *       is silent - there is no second function to disagree with;</li>
 *   <li>two functions that lock <b>different</b> objects are silent -
 *       the sets differ, so they cannot contend;</li>
 *   <li>a C++ class with two {@code std::mutex} members, whose two
 *       methods lock them in opposite orders, is reported.</li>
 * </ul>
 *
 * <p>The checker is built directly and the rule registry is not
 * consulted, so the cases do not depend on a rule being registered.</p>
 */
public class R311LockOrderTest {

    /** Run the checker over one source and return its findings. */
    private static List<Finding> run(String src) throws Exception {
        TacProgram prog = new TacBuilder().build(TacDemo.parse(src));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, "test.c");
        FindingReporter reporter = new FindingReporter();
        CheckerRegistry registry = CheckerRegistry.builder()
                .addClass(LockOrderChecker.class)
                .build();
        new AnalysisEngine(store, registry, reporter).run();
        return reporter.findings();
    }

    /** The findings the checker reported under its own rule id. */
    private static List<Finding> lockOrderFindings(List<Finding> findings) {
        return findings.stream()
                .filter(f -> LockOrderChecker.RULE_ID.equals(f.ruleId()))
                .toList();
    }

    @Test
    void checkerHasStableId() {
        LockOrderChecker checker = new LockOrderChecker();
        assertEquals("LockOrder", checker.id());
        assertEquals(Finding.Severity.MEDIUM, checker.defaultSeverity());
        assertEquals("LOCK_ORDER", LockOrderChecker.RULE_ID);
        assertEquals("LOCK_ORDER", checker.findingRuleId());
    }

    @Test
    void oppositeLockOrderIsReported() throws Exception {
        // Two helpers, two shared locks, opposite acquisition order: the
        // classic AB-BA shape.  A third function is the leaf both of
        // them call, so the two helpers are not leaves themselves.
        String src = """
                #include <pthread.h>

                pthread_mutex_t g_cache_lock;
                pthread_mutex_t g_index_lock;

                static void store_entry(int key, int value) {
                    (void)key;
                    (void)value;
                }

                static void cache_insert(int key, int value) {
                    pthread_mutex_lock(&g_cache_lock);
                    pthread_mutex_lock(&g_index_lock);
                    store_entry(key, value);
                    pthread_mutex_unlock(&g_index_lock);
                    pthread_mutex_unlock(&g_cache_lock);
                }

                static void index_insert(int key, int value) {
                    pthread_mutex_lock(&g_index_lock);
                    pthread_mutex_lock(&g_cache_lock);
                    store_entry(key, value);
                    pthread_mutex_unlock(&g_cache_lock);
                    pthread_mutex_unlock(&g_index_lock);
                }
                """;
        List<Finding> findings = lockOrderFindings(run(src));
        assertEquals(1, findings.size(),
                "one inverted pair, one finding; got " + findings);
        Finding f = findings.get(0);
        assertEquals(Finding.Kind.SUSPICIOUS_PATH, f.kind());
        assertEquals(Finding.Severity.MEDIUM, f.severity());
        String message = f.message();
        assertTrue(message.contains("cache_insert"),
                "the finding names the first function; got " + message);
        assertTrue(message.contains("index_insert"),
                "the finding names the second function; got " + message);
    }

    @Test
    void consistentLockOrderIsSilent() throws Exception {
        // The control group: the same two helpers, the same two locks,
        // the same order.  Nothing to disagree about.
        String src = """
                #include <pthread.h>

                pthread_mutex_t g_cache_lock;
                pthread_mutex_t g_index_lock;

                static void store_entry(int key, int value) {
                    (void)key;
                    (void)value;
                }

                static void cache_insert(int key, int value) {
                    pthread_mutex_lock(&g_cache_lock);
                    pthread_mutex_lock(&g_index_lock);
                    store_entry(key, value);
                    pthread_mutex_unlock(&g_index_lock);
                    pthread_mutex_unlock(&g_cache_lock);
                }

                static void index_insert(int key, int value) {
                    pthread_mutex_lock(&g_cache_lock);
                    pthread_mutex_lock(&g_index_lock);
                    store_entry(key, value);
                    pthread_mutex_unlock(&g_index_lock);
                    pthread_mutex_unlock(&g_cache_lock);
                }
                """;
        List<Finding> findings = lockOrderFindings(run(src));
        assertEquals(0, findings.size(),
                "a consistent order is not a deadlock; got " + findings);
    }

    @Test
    void singleFunctionLockAndUnlockIsSilent() throws Exception {
        // One function that locks and unlocks in a consistent order: a
        // sequence with no second function to disagree with.
        String src = """
                #include <pthread.h>

                pthread_mutex_t g_cache_lock;
                pthread_mutex_t g_index_lock;

                static void update_entry(int key) {
                    pthread_mutex_lock(&g_cache_lock);
                    pthread_mutex_lock(&g_index_lock);
                    (void)key;
                    pthread_mutex_unlock(&g_index_lock);
                    pthread_mutex_unlock(&g_cache_lock);
                }
                """;
        List<Finding> findings = lockOrderFindings(run(src));
        assertEquals(0, findings.size(),
                "one function cannot deadlock against itself; got " + findings);
    }

    @Test
    void differentMutexesAreSilent() throws Exception {
        // Two functions that lock two different pairs of mutexes: the
        // sets differ, so the two functions never hold the same locks
        // and cannot deadlock against each other.
        String src = """
                #include <pthread.h>

                pthread_mutex_t g_reader_lock;
                pthread_mutex_t g_writer_lock;
                pthread_mutex_t g_audit_lock;
                pthread_mutex_t g_stats_lock;

                static void reader_acquire(void) {
                    pthread_mutex_lock(&g_reader_lock);
                    pthread_mutex_lock(&g_writer_lock);
                    pthread_mutex_unlock(&g_writer_lock);
                    pthread_mutex_unlock(&g_reader_lock);
                }

                static void auditor_acquire(void) {
                    pthread_mutex_lock(&g_audit_lock);
                    pthread_mutex_lock(&g_stats_lock);
                    pthread_mutex_unlock(&g_stats_lock);
                    pthread_mutex_unlock(&g_audit_lock);
                }
                """;
        List<Finding> findings = lockOrderFindings(run(src));
        assertEquals(0, findings.size(),
                "different lock sets are not a deadlock; got " + findings);
    }

    @Test
    void sameNamedMembersOfDifferentClassesAreDifferentLocks()
            throws Exception {
        // Two classes with members of the same name: a name is not an
        // object, so the two classes' mutexes are two different locks
        // and the two classes do not contend.
        String src = """
                #include <mutex>

                class ReaderGuard {
                public:
                    std::mutex reader_lock;
                    std::mutex index_lock;
                    void take(void) {
                        reader_lock.lock();
                        index_lock.lock();
                        index_lock.unlock();
                        reader_lock.unlock();
                    }
                    void give(void) {
                        reader_lock.lock();
                        index_lock.lock();
                        index_lock.unlock();
                        reader_lock.unlock();
                    }
                };

                class WriterGuard {
                public:
                    std::mutex reader_lock;
                    std::mutex index_lock;
                    void take(void) {
                        reader_lock.lock();
                        index_lock.lock();
                        index_lock.unlock();
                        reader_lock.unlock();
                    }
                    void give(void) {
                        reader_lock.lock();
                        index_lock.lock();
                        index_lock.unlock();
                        reader_lock.unlock();
                    }
                };
                """;
        List<Finding> findings = lockOrderFindings(run(src));
        assertEquals(0, findings.size(),
                "two classes' same-named mutexes are two locks; got " + findings);
    }

    @Test
    void cxxClassWithTwoMutexMembersIsReported() throws Exception {
        // A C++ class with two std::mutex members: the two methods lock
        // them in opposite order.  The lock is a member call here, so the
        // lock is the object the member belongs to, not an argument.
        String src = """
                #include <mutex>

                class CacheGuard {
                public:
                    std::mutex cache_lock;
                    std::mutex index_lock;

                    void insert_entry(int key, int value) {
                        cache_lock.lock();
                        index_lock.lock();
                        (void)key;
                        (void)value;
                        index_lock.unlock();
                        cache_lock.unlock();
                    }

                    void reindex_entry(int key, int value) {
                        index_lock.lock();
                        cache_lock.lock();
                        (void)key;
                        (void)value;
                        cache_lock.unlock();
                        index_lock.unlock();
                    }
                };
                """;
        List<Finding> findings = lockOrderFindings(run(src));
        assertEquals(1, findings.size(),
                "one inverted pair, one finding; got " + findings);
        Finding f = findings.get(0);
        String message = f.message();
        assertTrue(message.contains("insert_entry"),
                "the finding names the first method; got " + message);
        assertTrue(message.contains("reindex_entry"),
                "the finding names the second method; got " + message);
    }
}
