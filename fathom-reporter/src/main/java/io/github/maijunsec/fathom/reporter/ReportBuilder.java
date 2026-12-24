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
package io.github.maijunsec.fathom.reporter;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import io.github.maijunsec.fathom.reporter.format.Report;
import io.github.maijunsec.fathom.reporter.format.ReportIssue;
import io.github.maijunsec.fathom.reporter.format.RuleDefinition;

/**
 * One-stop entry point: converts a list of {@link Finding}
 * (or a {@link FindingReporter}) into a {@link Report} ready
 * to emit as JSON.
 *
 * <p>Example:</p>
 * <pre>
 *   AnalysisEngine engine = new AnalysisEngine(store, registry, reporter);
 *   engine.run();
 *   Report report = new ReportBuilder().build(reporter);
 *   String json = new JsonEmitter().toJson(report);
 * </pre>
 *
 * <p>The builder is stateless and thread-safe; the same
 * instance can be reused across multiple reports.</p>
 */
public final class ReportBuilder {

    private final RuleRegistry ruleRegistry;
    private final ReportGenerator generator;

    /** Default: {@link RuleRegistry#defaults()}. */
    public ReportBuilder() {
        this(RuleRegistry.defaults());
    }

    public ReportBuilder(RuleRegistry ruleRegistry) {
        this.ruleRegistry = ruleRegistry;
        this.generator = new ReportGenerator(ruleRegistry);
    }

    /** Build a {@link Report} from a single list of findings. */
    public Report build(List<Finding> findings) {
        List<ReportIssue> issues = generator.toReportIssues(findings);
        return buildFromIssues(issues);
    }

    /** Build a {@link Report} from a {@link FindingReporter}
     *  (the analysis engine's output collector). */
    public Report build(FindingReporter reporter) {
        return build(reporter.findings());
    }

    /** Build a {@link Report} from already-converted issues. */
    public Report buildFromIssues(List<ReportIssue> issues) {
        // The rules field only contains rules actually referenced
        // by issues, keeping the JSON compact.
        Set<String> usedRuleIds = new LinkedHashSet<>();
        for (ReportIssue issue : issues) {
            usedRuleIds.add(issue.ruleId());
        }
        List<RuleDefinition> usedRules = new ArrayList<>();
        for (String id : usedRuleIds) {
            usedRules.add(ruleRegistry.forId(id));
        }
        return new Report(issues, usedRules);
    }
}
