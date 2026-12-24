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

import java.util.Objects;

/**
 * Exception thrown by {@link Tool} when tool execution fails. The agent loop
 * catches this exception, wraps the message as a {@code ToolMessage(isError=true)}
 * reply, and feeds it back to the LLM so the model can react.
 *
 * <p>Mirrors opencode's {@code ToolFailure}.</p>
 */
public class ToolException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    /** Stable machine-readable error code (e.g. {@code "binary_not_found"}). */
    private final String code;

    public ToolException(String code, String message) {
        super(message);
        this.code = Objects.requireNonNull(code, "code");
    }

    public ToolException(String code, String message, Throwable cause) {
        super(message, cause);
        this.code = Objects.requireNonNull(code, "code");
    }

    public String code() {
        return code;
    }

    /** Convenience: render a single-line error message for the LLM. */
    public static ToolException notFound(String tool, String resource) {
        return new ToolException("not_found",
                tool + ": required resource not found: " + resource);
    }

    public static ToolException invalidArgs(String tool, String reason) {
        return new ToolException("invalid_args",
                tool + ": invalid arguments: " + reason);
    }

    public static ToolException internal(String tool, Throwable t) {
        return new ToolException("internal",
                tool + ": internal error: " + t.getMessage(), t);
    }
}
