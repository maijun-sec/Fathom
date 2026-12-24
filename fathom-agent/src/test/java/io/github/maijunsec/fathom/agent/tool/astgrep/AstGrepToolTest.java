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
package io.github.maijunsec.fathom.agent.tool.astgrep;

import com.google.gson.JsonObject;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import io.github.maijunsec.fathom.agent.tool.ToolContext;
import io.github.maijunsec.fathom.agent.tool.ToolException;
import io.github.maijunsec.fathom.agent.tool.ToolResult;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Exercises the public surface of {@link AstGrepTool} —
 * parameter validation, regex selection, file/directory scanning.
 *
 * <p>Source files are written under {@link TempDir} so this test
 * does not depend on any pre-existing fixture.</p>
 */
class AstGrepToolTest {

    private static final String C_SAMPLE =
            "#include <stdlib.h>\n" +
            "void g() { int x = 1; free((void*)0); }\n" +
            "int main() { int a = malloc(4); g(); return 0; }\n";

    @Test
    void findFunctionCallByRegex(@TempDir Path tmp) throws Exception {
        Path src = write(tmp, "foo.c", C_SAMPLE);
        JsonObject args = args(java.util.Map.of(
                "path",      src.toString(),
                "kind",      "call_expression",
                "textRegex", "^\\s*free\\s*\\("));
        AstGrepTool tool = new AstGrepTool();
        ToolResult result = tool.execute(args, ToolContext.of("s1", "c1", tool.id()));
        assertNotNull(result);
        assertTrue(hasMatchCountAtLeast(result, 1),
                "expected at least one free(...) match: " + result.output());
    }

    @Test
    void findDeclarationByRegex(@TempDir Path tmp) throws Exception {
        Path src = write(tmp, "decl.c", "int g = 0;\nint main(){return 0;}\n");
        JsonObject args = args(java.util.Map.of(
                "path",      src.toString(),
                "kind",      "declaration",
                "textRegex", "\\bint\\b.*\\bg\\b"));
        AstGrepTool tool = new AstGrepTool();
        ToolResult result = tool.execute(args, ToolContext.of("s1", "c2", tool.id()));
        assertNotNull(result);
        assertTrue(hasMatchCountAtLeast(result, 1),
                "expected int g match: " + result.output());
    }

    @Test
    void kindAnyMatchesAllNodes(@TempDir Path tmp) throws Exception {
        Path src = write(tmp, "any.c", "void f(){}\nint main(){return 0;}\n");
        JsonObject args = args(java.util.Map.of(
                "path", src.toString(),
                "kind", "any"));
        AstGrepTool tool = new AstGrepTool();
        ToolResult result = tool.execute(args, ToolContext.of("s1", "c3", tool.id()));
        assertNotNull(result);
        assertTrue(hasMatchCountAtLeast(result, 1),
                "any kind should produce >=1 match: " + result.output());
    }

    @Test
    void invalidPathThrows(@TempDir Path tmp) {
        JsonObject args = args(java.util.Map.of(
                "path", tmp.resolve("does_not_exist.c").toString(),
                "kind", "any"));
        AstGrepTool tool = new AstGrepTool();
        ToolException e = assertThrows(ToolException.class,
                () -> tool.execute(args, ToolContext.of("s1", "c4", tool.id())));
        assertEquals("not_found", e.code());
    }

    @Test
    void invalidRegexThrows(@TempDir Path tmp) throws Exception {
        Path src = write(tmp, "regex.c", "int main(){return 0;}\n");
        JsonObject args = args(java.util.Map.of(
                "path",      src.toString(),
                "kind",      "any",
                "textRegex", "["));
        AstGrepTool tool = new AstGrepTool();
        ToolException e = assertThrows(ToolException.class,
                () -> tool.execute(args, ToolContext.of("s1", "c5", tool.id())));
        assertEquals("invalid_args", e.code());
    }

    @Test
    void directoryScanFindsAcrossFiles(@TempDir Path tmp) throws Exception {
        write(tmp, "a.c", "void fa(){ free(0); }\n");
        write(tmp, "b.c", "void fb(){ free(0); }\n");
        JsonObject args = args(java.util.Map.of(
                "path",      tmp.toString(),
                "kind",      "call_expression",
                "textRegex", "^\\s*free\\s*\\("));
        AstGrepTool tool = new AstGrepTool();
        ToolResult result = tool.execute(args, ToolContext.of("s1", "c6", tool.id()));
        assertNotNull(result);
        assertTrue(result.output().contains("a.c"),
                "expected a.c in output: " + result.output());
        assertTrue(result.output().contains("b.c"),
                "expected b.c in output: " + result.output());
    }

    private static Path write(Path dir, String name, String content) throws Exception {
        Path f = dir.resolve(name);
        Files.writeString(f, content);
        return f;
    }

    private static JsonObject args(java.util.Map<String, Object> map) {
        JsonObject o = new JsonObject();
        map.forEach((k, v) -> o.addProperty(k, String.valueOf(v)));
        return o;
    }

    /**
     * The tool's render prefix always starts with
     * {@code "ast_grep ... matches=N"}. We parse that N and compare.
     * Avoids coupling the test to Gson's metadata JsonObject shape.
     */
    private static boolean hasMatchCountAtLeast(ToolResult r, int min) {
        String s = r.output();
        if (s == null) return false;
        for (String line : s.split("\\R")) {
            if (line.startsWith("ast_grep") && line.contains(" matches=")) {
                int eq = line.indexOf(" matches=") + " matches=".length();
                String tail = line.substring(eq).trim();
                try { return Integer.parseInt(tail) >= min; }
                catch (NumberFormatException ignored) { return false; }
            }
        }
        return false;
    }
}
