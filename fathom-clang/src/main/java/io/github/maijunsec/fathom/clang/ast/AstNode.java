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

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

/**
 * One node of the compact AST the Clang sidecar emits.
 *
 * <p>The sidecar writes every node as a JSON object with a {@code "k"}
 * discriminator plus kind-specific fields; the shape is deliberately
 * open (no per-kind Java class) so that adding a node kind to the
 * worker does not require a coordinated change on the Java side.</p>
 */
public final class AstNode {

    private final JsonObject obj;

    private AstNode(JsonObject obj) {
        this.obj = obj;
    }

    /** Wrap a JSON object, or return {@code null} for a missing one. */
    public static AstNode of(JsonObject o) {
        return o == null ? null : new AstNode(o);
    }

    /** The raw JSON behind this node. */
    public JsonObject json() {
        return obj;
    }

    /** The node kind discriminator ({@code "k"}). */
    public String kind() {
        return str("k", "");
    }

    /** True when this node has the given kind. */
    public boolean is(String kind) {
        return kind.equals(kind());
    }

    // ------------------------------------------------------------- scalars

    public boolean has(String name) {
        JsonElement e = obj.get(name);
        return e != null && !e.isJsonNull();
    }

    public String str(String name) {
        return str(name, null);
    }

    public String str(String name, String def) {
        JsonElement e = obj.get(name);
        if (e == null || e.isJsonNull()) {
            return def;
        }
        return e.getAsString();
    }

    public boolean flag(String name) {
        JsonElement e = obj.get(name);
        return e != null && !e.isJsonNull() && e.getAsBoolean();
    }

    public int i(String name, int def) {
        JsonElement e = obj.get(name);
        if (e == null || e.isJsonNull()) {
            return def;
        }
        try {
            return e.getAsInt();
        } catch (RuntimeException ex) {
            return def;
        }
    }

    // ------------------------------------------------------------- objects

    /** A nested node, or {@code null}. */
    public AstNode node(String name) {
        JsonElement e = obj.get(name);
        if (e == null || !e.isJsonObject()) {
            return null;
        }
        return new AstNode(e.getAsJsonObject());
    }

    /** A list of nested nodes; never {@code null}. */
    public List<AstNode> nodes(String name) {
        JsonElement e = obj.get(name);
        if (e == null || !e.isJsonArray()) {
            return Collections.emptyList();
        }
        JsonArray arr = e.getAsJsonArray();
        List<AstNode> out = new ArrayList<>(arr.size());
        for (JsonElement item : arr) {
            if (item.isJsonObject()) {
                out.add(new AstNode(item.getAsJsonObject()));
            }
        }
        return out;
    }

    /** The {@code type} field as a type object, or {@code null}. */
    public AstType type() {
        return type("type");
    }

    /** The {@code type} field under an arbitrary name, or {@code null}. */
    public AstType type(String name) {
        JsonElement e = obj.get(name);
        if (e == null || !e.isJsonObject()) {
            return null;
        }
        return new AstType(e.getAsJsonObject());
    }

    // -------------------------------------------------------- source spots

    /** 1-based line of the node, or {@code -1}. */
    public int line() {
        return i("line", -1);
    }

    /** 1-based column of the node, or {@code -1}. */
    public int column() {
        return i("col", -1);
    }

    /** 1-based line of the node's end, or the start line. */
    public int endLine() {
        int e = i("endLine", -1);
        return e > 0 ? e : line();
    }

    /** 1-based column of the node's end, or the start column. */
    public int endColumn() {
        int e = i("endCol", -1);
        return e > 0 ? e : column();
    }

    @Override
    public String toString() {
        return "AstNode(" + kind() + ")";
    }
}
