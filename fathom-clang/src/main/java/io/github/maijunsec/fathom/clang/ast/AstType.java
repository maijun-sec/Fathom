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
package io.github.maijunsec.fathom.clang.ast;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

/**
 * One type of the compact AST the Clang sidecar emits.
 *
 * <p>The wire form is a JSON object with a {@code "t"} tag and
 * tag-specific fields:</p>
 * <pre>
 *   {"t":"int","size":4}
 *   {"t":"ptr","to":{...}}
 *   {"t":"array","elem":{...},"size":10}
 *   {"t":"record","name":"Point","kind":"struct","fields":[...],"size":8}
 *   {"t":"enum","name":"Color","size":4,"signed":true}
 *   {"t":"typedef","name":"size_t","under":{...}}
 *   {"t":"func","ret":{...},"params":[...],"variadic":false}
 *   {"t":"unknown"}
 * </pre>
 */
public final class AstType {

    private final JsonObject obj;

    AstType(JsonObject obj) {
        this.obj = obj;
    }

    /** Wrap a JSON object, or return {@code null} for a missing one. */
    public static AstType of(JsonObject o) {
        return o == null ? null : new AstType(o);
    }

    /** The raw JSON behind this type. */
    public JsonObject json() {
        return obj;
    }

    /** The type tag ({@code "int"}, {@code "ptr"}, {@code "record"}, ...). */
    public String tag() {
        JsonElement e = obj.get("t");
        return (e == null || e.isJsonNull()) ? "unknown" : e.getAsString();
    }

    /** The size in bytes, or {@code -1} when the type has no size. */
    public int size() {
        JsonElement e = obj.get("size");
        if (e == null || e.isJsonNull()) {
            return -1;
        }
        try {
            return e.getAsInt();
        } catch (RuntimeException ex) {
            return -1;
        }
    }

    /** The pointee / element / underlying type, or {@code null}. */
    public AstType inner(String name) {
        JsonElement e = obj.get(name);
        if (e == null || !e.isJsonObject()) {
            return null;
        }
        return new AstType(e.getAsJsonObject());
    }

    /** The pointee type of a pointer. */
    public AstType pointee() {
        return inner("to");
    }

    /** The element type of an array. */
    public AstType element() {
        return inner("elem");
    }

    /** The underlying type of a typedef. */
    public AstType underlying() {
        return inner("under");
    }

    /** The return type of a function type. */
    public AstType result() {
        return inner("ret");
    }

    /** The declared name of a named type (record / enum / typedef). */
    public String name() {
        JsonElement e = obj.get("name");
        return (e == null || e.isJsonNull()) ? "" : e.getAsString();
    }

    /** The record flavour ({@code struct} / {@code class} / {@code union}). */
    public String recordKind() {
        JsonElement e = obj.get("kind");
        return (e == null || e.isJsonNull()) ? "struct" : e.getAsString();
    }

    /** True for a signed enum. */
    public boolean isSigned() {
        JsonElement e = obj.get("signed");
        return e != null && !e.isJsonNull() && e.getAsBoolean();
    }

    /** True for a variadic function type. */
    public boolean isVariadic() {
        JsonElement e = obj.get("variadic");
        return e != null && !e.isJsonNull() && e.getAsBoolean();
    }

    @Override
    public String toString() {
        return "AstType(" + tag() + ")";
    }
}
