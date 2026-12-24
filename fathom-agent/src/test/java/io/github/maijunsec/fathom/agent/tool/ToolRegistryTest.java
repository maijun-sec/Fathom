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

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Sanity-checks the in-memory {@link ToolRegistry}.
 */
class ToolRegistryTest {

    @Test
    void registerAndFind() {
        Tool echo = stub("echo", "echoes args");
        Tool ping = stub("ping", "pings back");
        ToolRegistry registry = ToolRegistry.builder()
                .add(echo).add(ping).build();

        assertEquals(2, registry.size());
        assertSame(echo, registry.find("echo").orElseThrow());
        assertSame(ping, registry.find("ping").orElseThrow());

        Optional<Tool> missing = registry.find("nope");
        assertTrue(missing.isEmpty());
        assertThrows(ToolException.class, () -> registry.require("nope"));
    }

    @Test
    void duplicateIdRejected() {
        Tool a = stub("dup", "first");
        Tool b = stub("dup", "second");
        assertThrows(IllegalArgumentException.class,
                () -> ToolRegistry.builder().add(a).add(b).build());
    }

    @Test
    void toWireToolsIncludesFunctionWrapper() {
        ToolRegistry registry = ToolRegistry.builder()
                .add(stub("echo", "echoes args")).build();

        List<Map<String, Object>> wire = registry.toWireTools();
        assertEquals(1, wire.size());
        Map<String, Object> entry = wire.get(0);
        assertEquals("function", entry.get("type"));
        @SuppressWarnings("unchecked")
        Map<String, Object> fn = (Map<String, Object>) entry.get("function");
        assertEquals("echo",  fn.get("name"));
        assertEquals("echoes args", fn.get("description"));
        assertNotNull(fn.get("parameters"));
    }

    @Test
    void describeRosterIsBulletList() {
        ToolRegistry registry = ToolRegistry.builder()
                .add(stub("a", "first"))
                .add(stub("b", "second")).build();
        String roster = registry.describeRoster();
        assertTrue(roster.startsWith("•"), "roster should start with a bullet, got: " + roster);
        assertTrue(roster.contains("a"));
        assertTrue(roster.contains("b"));
    }

    // ───────────────────────────── helpers ─────────────────────────────

    private static Tool stub(String id, String description) {
        return new Tool() {
            @Override public String id() { return id; }
            @Override public String description() { return description; }
            @Override public JsonObject parametersSchema() {
                JsonObject s = new JsonObject();
                s.addProperty("type", "object");
                s.add("properties", new JsonObject());
                JsonArray req = new JsonArray();
                // no required fields
                s.add("required", req);
                return s;
            }
            @Override public ToolResult execute(JsonObject args, ToolContext ctx) {
                return ToolResult.of(id, args.toString());
            }
        };
    }
}
