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
package io.github.maijunsec.fathom.style;

import java.util.List;

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.style.ast.AstChecker;
import io.github.maijunsec.fathom.style.ast.AstDispatcher;
import io.github.maijunsec.fathom.style.ast.AstParser;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Shared helpers for the rule tests.
 *
 * <p>Every rule test parses a snippet, runs one rule over it, and checks the
 * findings. These helpers make that three lines.</p>
 */
public final class RuleTestSupport {

    private RuleTestSupport() {}

    /** Parse a C++ snippet. */
    public static IASTTranslationUnit parse(String source) {
        return AstParser.parse(source);
    }

    /** Parse a C snippet. */
    public static IASTTranslationUnit parseC(String source) {
        return AstParser.parseC(source);
    }

    /** Run one rule over a snippet and return its findings. */
    public static List<Finding> run(AstChecker rule, String source) {
        return run(rule, parse(source), source);
    }

    /** Run one rule over a parsed unit and return its findings. */
    public static List<Finding> run(AstChecker rule, IASTTranslationUnit tu) {
        return run(rule, tu, null);
    }

    /**
     * Run one rule over a parsed unit and return its findings.
     *
     * <p>The source text is handed to the rule through the context, so a rule
     * that reads the raw file (a rule about comments or indentation) sees it
     * in the unit tests exactly as it does in the corpus run.</p>
     */
    public static List<Finding> run(AstChecker rule, IASTTranslationUnit tu, String source) {
        StyleContext ctx = new StyleContext(tu, "<test>", source);
        new AstDispatcher().register(rule).run(ctx);
        return ctx.findings();
    }

    /** The number of findings one rule produces over a snippet. */
    public static int count(AstChecker rule, String source) {
        return run(rule, source).size();
    }

    /** The number of findings one rule produces over a parsed unit. */
    public static int count(AstChecker rule, IASTTranslationUnit tu) {
        return run(rule, tu).size();
    }
}
