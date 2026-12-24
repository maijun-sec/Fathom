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
package io.github.maijunsec.fathom.style.checks;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFileLocation;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTStatement;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "missing-required-crypto-step".
 *
 * <p>Detects: a cipher that is set up but never used to completion.</p>
 *
 * <p>The EVP interface splits a cipher operation into three calls: an
 * initialisation that sets the key and the mode, one or more updates
 * that transform the data, and a final call that flushes the last block
 * and produces the result. A sequence that has the initialisation but
 * neither the update nor the final call encrypts nothing at all, and
 * returns either the plaintext or an error that the caller may not
 * check.</p>
 *
 * <p>The predicate: a call to {@code EVP_EncryptInit},
 * {@code EVP_DecryptInit} or {@code EVP_CipherInit} in a function that
 * holds neither the matching {@code ...Update} call nor the matching
 * {@code ...Final} call.</p>
 */
public final class MissingRequiredCryptoStepChecker extends AbstractStyleCheck {

    /** The initialisation calls, and the family they belong to. */
    private static final List<String> INIT_CALLS = List.of(
            "EVP_EncryptInit", "EVP_DecryptInit", "EVP_CipherInit");

    public MissingRequiredCryptoStepChecker() {
        super("missing-required-crypto-step", "cipher sequence missing a required step",
              REQUIRED, IASTFunctionDefinition.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionDefinition function)) return;
        IASTStatement body = function.getBody();
        if (body == null) return;

        List<IASTFunctionCallExpression> calls = callsOf(body);
        for (IASTFunctionCallExpression call : calls) {
            String name = calleeName(call);
            if (name.isEmpty()) continue;
            if (!INIT_CALLS.contains(name)) continue;
            String family = name.substring(0, name.length() - "Init".length());
            boolean hasUpdate = false;
            boolean hasFinal = false;
            for (IASTFunctionCallExpression other : calls) {
                String otherName = calleeName(other);
                if (otherName.equals(family + "Update")) hasUpdate = true;
                if (otherName.equals(family + "Final")) hasFinal = true;
            }
            if (hasUpdate || hasFinal) continue;
            flag(ctx, call, "cipher sequence missing the required steps: " + name);
        }
    }

    // ─────────────────────────── helpers ───────────────────────────

    /** The calls of a function body, in source order. */
    private static List<IASTFunctionCallExpression> callsOf(IASTNode root) {
        List<IASTFunctionCallExpression> out = new ArrayList<>();
        ArrayDeque<IASTNode> stack = new ArrayDeque<>();
        stack.push(root);
        while (!stack.isEmpty()) {
            IASTNode node = stack.pop();
            if (node instanceof IASTFunctionCallExpression call) out.add(call);
            IASTNode[] children = node.getChildren();
            if (children == null) continue;
            for (IASTNode child : children) {
                if (child != null) stack.push(child);
            }
        }
        out.sort(Comparator.comparingInt(MissingRequiredCryptoStepChecker::offsetOf));
        return out;
    }

    /** The name a call is written with, without the qualifier. */
    private static String calleeName(IASTFunctionCallExpression call) {
        IASTExpression function = call.getFunctionNameExpression();
        if (function == null) return "";
        String raw = function.getRawSignature();
        if (raw == null) return "";
        raw = raw.trim();
        int scope = raw.lastIndexOf("::");
        return scope < 0 ? raw : raw.substring(scope + 2);
    }

    /** The offset of a node in the source, or {@code -1} when it has none. */
    private static int offsetOf(IASTNode node) {
        try {
            IASTFileLocation location = node.getFileLocation();
            if (location == null) return -1;
            return location.getNodeOffset();
        } catch (RuntimeException ex) {
            return -1;
        }
    }
}
