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
package io.github.maijunsec.fathom.agent.tool;

import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * In-memory registry of {@link Tool}s. Tools are looked up by
 * {@link Tool#id()} for LLM tool-call dispatch. Mirrors opencode's
 * {@code ToolRegistry} but flat (no async / service-locator).
 *
 * <p>Thread-safe: registration happens once at startup; lookup is
 * read-only thereafter.</p>
 *
 * <p>The roster is constructed in registration order so the LLM
 * sees the tools in a predictable sequence when concatenated into
 * the system prompt.</p>
 */
public final class ToolRegistry {

    private final Map<String, Tool> byId;
    private final List<Tool> ordered;

    private ToolRegistry(Map<String, Tool> byId, List<Tool> ordered) {
        this.byId = Map.copyOf(byId);
        this.ordered = List.copyOf(ordered);
    }

    /** Look up by id. Returns empty if not registered. */
    public Optional<Tool> find(String id) {
        if (id == null) return Optional.empty();
        return Optional.ofNullable(byId.get(id));
    }

    /** Look up by id; throws {@link ToolException} if missing. */
    public Tool require(String id) {
        return find(id).orElseThrow(() ->
                new ToolException("unknown_tool",
                        "Tool not registered: '" + id
                                + "'. Registered: " + byId.keySet()));
    }

    /** Number of registered tools. */
    public int size() {
        return ordered.size();
    }

    /** Unmodifiable ordered view of registered tools. */
    public List<Tool> all() {
        return ordered;
    }

    /** Build a {@code tools} JSON array suitable for the OpenAI request body. */
    public List<Map<String, Object>> toWireTools() {
        List<Map<String, Object>> out = new java.util.ArrayList<>(ordered.size());
        for (Tool t : ordered) {
            Map<String, Object> e = new java.util.LinkedHashMap<>();
            e.put("type", "function");
            Map<String, Object> fn = new java.util.LinkedHashMap<>();
            fn.put("name", t.id());
            fn.put("description", t.description());
            fn.put("parameters", t.parametersSchema());
            e.put("function", fn);
            out.add(e);
        }
        return out;
    }

    /** Human-readable roster for the system prompt narrative. */
    public String describeRoster() {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < ordered.size(); i++) {
            if (i > 0) sb.append("\n");
            Tool t = ordered.get(i);
            sb.append("• ").append(t.id())
              .append(" — ").append(t.description());
        }
        return sb.toString();
    }

    // ─────────────────────────────── builder ───────────────────────────────

    public static Builder builder() {
        return new Builder();
    }

    public static final class Builder {
        private final LinkedHashMap<String, Tool> tools = new LinkedHashMap<>();

        private Builder() {}

        public Builder add(Tool tool) {
            Objects.requireNonNull(tool, "tool");
            String id = tool.id();
            if (tools.containsKey(id)) {
                throw new IllegalArgumentException(
                        "duplicate tool id: " + id);
            }
            tools.put(id, tool);
            return this;
        }

        public Builder addAll(Collection<? extends Tool> ts) {
            Objects.requireNonNull(ts, "tools");
            for (Tool t : ts) add(t);
            return this;
        }

        public ToolRegistry build() {
            return new ToolRegistry(tools, List.copyOf(tools.values()));
        }
    }
}
