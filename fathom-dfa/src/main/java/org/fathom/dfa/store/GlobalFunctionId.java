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
package org.fathom.dfa.store;

import java.util.Objects;

/**
 * The immutable identity of a function in the global TAC store.
 *
 * <p>Functions are identified by their mangled name when available
 * (the common case for C++), or otherwise by a synthetic
 * file:function:line triple to avoid collisions.</p>
 */
public record GlobalFunctionId(String namespace, String symbol) {

    public GlobalFunctionId {
        Objects.requireNonNull(namespace, "namespace");
        Objects.requireNonNull(symbol, "symbol");
        if (namespace.isBlank()) throw new IllegalArgumentException("namespace is blank");
        if (symbol.isBlank())    throw new IllegalArgumentException("symbol is blank");
    }

    @Override public String toString() { return namespace + "::" + symbol; }

    public static GlobalFunctionId ofFileFunction(String file, String function) {
        return new GlobalFunctionId("file:" + file, function);
    }
}
