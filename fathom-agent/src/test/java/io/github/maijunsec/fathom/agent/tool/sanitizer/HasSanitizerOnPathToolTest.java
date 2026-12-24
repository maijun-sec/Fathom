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
package io.github.maijunsec.fathom.agent.tool.sanitizer;

import com.google.gson.JsonObject;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import io.github.maijunsec.fathom.agent.tool.ToolContext;
import io.github.maijunsec.fathom.agent.tool.ToolResult;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Exercises {@link HasSanitizerOnPathTool} against a real source file:
 * the branch that guards the value, the call that sanitises it, the
 * assignment that replaces it with a constant, and the case where
 * nothing is on the path at all.
 */
class HasSanitizerOnPathToolTest {

    private static final String C_SAMPLE =
            "#include <stdlib.h>\n"
            + "#include <stdio.h>\n"
            + "\n"
            + "static char *escapeHtml(char *s) { return s; }\n"
            + "\n"
            + "void handler(void) {\n"
            + "    char *data = getenv(\"FATHOM_TEST\");\n"
            + "    if (data == NULL) { return; }\n"
            + "    char *safe = escapeHtml(data);\n"
            + "    printf(\"%s\", safe);\n"
            + "}\n"
            + "\n"
            + "void plain(void) {\n"
            + "    char *data = getenv(\"FATHOM_TEST\");\n"
            + "    printf(\"%s\", data);\n"
            + "}\n";

    @Test
    void findsTheGuardAndTheSanitiser(@TempDir Path tmp) throws Exception {
        Path src = write(tmp, "guard.c", C_SAMPLE);
        JsonObject args = args(src, "handler", "data");
        HasSanitizerOnPathTool tool = new HasSanitizerOnPathTool();
        ToolResult result = tool.execute(args, ToolContext.of("s1", "c1", tool.id()));
        assertNotNull(result);
        String out = result.output();
        assertTrue(out.contains("branch on data"),
                "the branch that guards the value is reported: " + out);
        assertTrue(out.contains("escapeHtml"),
                "the call that sanitises the value is reported: " + out);
    }

    @Test
    void findsTheConstantAssignment(@TempDir Path tmp) throws Exception {
        Path src = write(tmp, "const.c",
                "void handler(void) {\n"
                + "    char *data = \"\";\n"
                + "    data = \"safe\";\n"
                + "    use(data);\n"
                + "}\n");
        JsonObject args = args(src, "handler", "data");
        HasSanitizerOnPathTool tool = new HasSanitizerOnPathTool();
        ToolResult result = tool.execute(args, ToolContext.of("s1", "c2", tool.id()));
        assertNotNull(result);
        assertTrue(result.output().contains("assigned a constant"),
                "the assignment of a constant is reported: " + result.output());
    }

    @Test
    void saysSoWhenNothingIsOnThePath(@TempDir Path tmp) throws Exception {
        Path src = write(tmp, "plain.c", C_SAMPLE);
        JsonObject args = args(src, "plain", "data");
        HasSanitizerOnPathTool tool = new HasSanitizerOnPathTool();
        ToolResult result = tool.execute(args, ToolContext.of("s1", "c3", tool.id()));
        assertNotNull(result);
        assertTrue(result.output().startsWith("(no guard / sanitiser"),
                "nothing is found on an unguarded path: " + result.output());
    }

    @Test
    void rejectsMissingArguments(@TempDir Path tmp) throws Exception {
        Path src = write(tmp, "args.c", C_SAMPLE);
        HasSanitizerOnPathTool tool = new HasSanitizerOnPathTool();
        JsonObject args = new JsonObject();
        assertThrows(RuntimeException.class,
                () -> tool.execute(args, ToolContext.of("s1", "c4", tool.id())),
                "path/function/var are required");
    }

    // ------------------------------------------------------------ helpers

    private static Path write(Path dir, String name, String content)
            throws Exception {
        Path p = dir.resolve(name);
        Files.writeString(p, content);
        return p;
    }

    private static JsonObject args(Path src, String fn, String var) {
        JsonObject a = new JsonObject();
        a.addProperty("path", src.toString());
        a.addProperty("function", fn);
        a.addProperty("var", var);
        return a;
    }
}
