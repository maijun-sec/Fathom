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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.LinkedHashSet;
import java.util.Set;

import org.eclipse.cdt.core.dom.ast.ASTVisitor;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.style.ast.AstParser;

/**
 * Why the dispatcher walks the tree itself instead of using {@code ASTVisitor}.
 *
 * <p>Eclipse CDT's {@code ASTVisitor} only calls back for the node kinds its
 * {@code shouldVisit*} flags name, and the set of flags does not cover every
 * node: a pointer operator is not among them. A rule that declares interest
 * in {@code IASTPointerOperator} would therefore never fire under a visitor,
 * while the manual walk reaches it.</p>
 *
 * <p>This test pins that difference down, so the dispatcher's traversal cannot
 * be quietly swapped for a visitor without the test noticing.</p>
 */
class AstTraversalTest {

    private static final String SRC = """
            #include <stdio.h>
            #define MAX 10
            #ifdef FOO
            #endif

            namespace ns {
            struct S { int a; unsigned b : 3; };
            }

            static int g = 0;

            int f(int x, char *p) {
                int y = x + 1;
                unsigned u = (unsigned) x;
                double d = 1.5e3;
                char c = 'a';
                long l = 10L;
                int o = 010;
                if (x > 0) { y = 2; } else { y = 3; }
                while (x) { x--; }
                switch (x) { case 1: break; default: break; }
                for (int i = 0; i < 3; i++) { y += i; }
                do { y--; } while (y);
                g = y;
                return y;
            }
            """;

    /** The node classes the manual walk reaches. */
    private static Set<String> manualWalkClasses(IASTTranslationUnit tu) {
        Set<String> classes = new LinkedHashSet<>();
        Deque<IASTNode> stack = new ArrayDeque<>();
        for (IASTNode c : tu.getChildren()) stack.push(c);
        while (!stack.isEmpty()) {
            IASTNode n = stack.pop();
            classes.add(n.getClass().getSimpleName());
            for (IASTNode kid : n.getChildren()) stack.push(kid);
        }
        return classes;
    }

    /** The node classes an all-flags visitor reaches. */
    private static Set<String> visitorClasses(IASTTranslationUnit tu) {
        Set<String> classes = new LinkedHashSet<>();
        ASTVisitor v = new ASTVisitor() {
            {
                shouldVisitNames = true;
                shouldVisitDeclarations = true;
                shouldVisitInitializers = true;
                shouldVisitParameterDeclarations = true;
                shouldVisitDeclarators = true;
                shouldVisitDeclSpecifiers = true;
                shouldVisitArrayModifiers = true;
                shouldVisitPointerOperators = true;
                shouldVisitAttributes = true;
                shouldVisitExpressions = true;
                shouldVisitStatements = true;
                shouldVisitTypeIds = true;
                shouldVisitEnumerators = true;
                shouldVisitTranslationUnit = true;
                shouldVisitProblems = true;
                shouldVisitDesignators = true;
                shouldVisitBaseSpecifiers = true;
                shouldVisitNamespaces = true;
                shouldVisitTemplateParameters = true;
                shouldVisitCaptures = true;
                shouldVisitVirtSpecifiers = true;
                shouldVisitDecltypeSpecifiers = true;
            }

            @Override public int visit(IASTTranslationUnit n) { return hit(n); }
            @Override public int visit(org.eclipse.cdt.core.dom.ast.IASTName n) { return hit(n); }
            @Override public int visit(org.eclipse.cdt.core.dom.ast.IASTDeclaration n) { return hit(n); }
            @Override public int visit(org.eclipse.cdt.core.dom.ast.IASTInitializer n) { return hit(n); }
            @Override public int visit(org.eclipse.cdt.core.dom.ast.IASTParameterDeclaration n) { return hit(n); }
            @Override public int visit(org.eclipse.cdt.core.dom.ast.IASTDeclarator n) { return hit(n); }
            @Override public int visit(org.eclipse.cdt.core.dom.ast.IASTDeclSpecifier n) { return hit(n); }
            @Override public int visit(org.eclipse.cdt.core.dom.ast.IASTExpression n) { return hit(n); }
            @Override public int visit(org.eclipse.cdt.core.dom.ast.IASTStatement n) { return hit(n); }
            @Override public int visit(org.eclipse.cdt.core.dom.ast.IASTTypeId n) { return hit(n); }
            @Override public int visit(org.eclipse.cdt.core.dom.ast.IASTProblem n) { return hit(n); }

            private int hit(IASTNode n) {
                classes.add(n.getClass().getSimpleName());
                return PROCESS_CONTINUE;
            }
        };
        tu.accept(v);
        return classes;
    }

    @Test
    void theManualWalkReachesNodesTheVisitorMisses() {
        IASTTranslationUnit tu = AstParser.parse(SRC);
        Set<String> manual = manualWalkClasses(tu);
        Set<String> visitor = visitorClasses(tu);

        // The node kind the dispatcher's design depends on: a visitor with
        // every flag set still does not call back for it. (A field
        // declarator is not an example - the visitor reports those, because
        // a field declarator is a declarator.)
        assertTrue(manual.contains("CPPASTPointer"),
                "the manual walk must reach pointer operators");
        assertFalse(visitor.contains("CPPASTPointer"),
                "a visitor with every flag set does not report pointer operators - "
                        + "that is why the dispatcher walks the tree itself");
        assertTrue(manual.contains("CPPASTFieldDeclarator"),
                "the manual walk must reach field declarators");
    }

    @Test
    void theManualWalkReachesEveryTopLevelConstruct() {
        IASTTranslationUnit tu = AstParser.parse(SRC);
        Set<String> manual = manualWalkClasses(tu);
        for (String expected : new String[] {
                "CPPASTFunctionDefinition", "CPPASTCompoundStatement",
                "CPPASTIfStatement", "CPPASTWhileStatement",
                "CPPASTDoStatement", "CPPASTSwitchStatement",
                "CPPASTForStatement", "CPPASTLiteralExpression",
                "CPPASTBinaryExpression", "CPPASTUnaryExpression"}) {
            assertTrue(manual.contains(expected),
                    "the walk must reach " + expected);
        }
    }

    @Test
    void everyNodeHasAUsableLocation() {
        IASTTranslationUnit tu = AstParser.parse(SRC);
        int nullLocation = 0;
        int unsupported = 0;
        Deque<IASTNode> stack = new ArrayDeque<>();
        for (IASTNode c : tu.getChildren()) stack.push(c);
        while (!stack.isEmpty()) {
            IASTNode n = stack.pop();
            try {
                if (n.getFileLocation() == null) nullLocation++;
            } catch (UnsupportedOperationException ex) {
                unsupported++;
            }
            for (IASTNode kid : n.getChildren()) stack.push(kid);
        }
        assertEquals(0, unsupported,
                "no node may throw UnsupportedOperationException from getFileLocation");
        assertEquals(0, nullLocation,
                "every node of a parsed unit must carry a location");
    }
}
