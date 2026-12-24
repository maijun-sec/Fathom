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
package io.github.maijunsec.fathom.agent.triage;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

/**
 * Centralised system / user prompts for the Finding triager. Kept
 * in one place so the agent loop stays a thin dispatcher.
 *
 * <p>The system prompt bundles:</p>
 * <ol>
 *   <li>The agent's role ("You are a static-analysis triage agent...").</li>
 *   <li>The tool roster as a human-readable list.</li>
 *   <li>The "always reply via confirm_verdict" contract.</li>
 * </ol>
 *
 * <p>The user prompt bundles:</p>
 * <ul>
 *   <li>the suspect finding's full record;</li>
 *   <li>a verdict format hint;</li>
 *   <li>where to look first (source location + function).</li>
 * </ul>
 */
public final class SystemPrompts {

    private SystemPrompts() {}

    /**
     * Build the {@code system} message seed for a triager run.
     *
     * @param toolRoster   bullet-list description, e.g.
     *                     {@code "• ast_grep — Search C/C++ source..."}
     */
    public static String system(String toolRoster) {
        return
                "You are a static-analysis triage agent reviewing C/C++ findings "
                + "produced by the fathom-dfa pipeline. Your job is to confirm or "
                + "refute a single Finding that the symbolic engine could not prove "
                + "with 100% confidence. You may read more source code via the tool "
                + "roster below. Always finish by calling the "
                + "{confirm_verdict} tool exactly once.\n\n"
                + "Available tools:\n"
                + toolRoster
                + "\n\n"
                + "Decision rules:\n"
                + "  • CONFIRMED       — you found a concrete scenario in the source "
                + "where the defect is reachable and not sanitised.\n"
                + "  • FALSE_POSITIVE  — the suspect source is unreachable, or "
                + "guarded by an earlier check, or the symbol cannot reach this "
                + "call site in any feasible path.\n"
                + "  • NEEDS_MORE_INFO — the verdict is uncertain. State what is "
                + "missing (file, function, constraint) so a human can re-run.\n"
                + "  • UNREACHABLE     — the source file or function simply cannot "
                + "be located in the current tree.\n";
    }

    /**
     * Build the {@code user} message seed that exposes the suspect
     * Finding to the LLM. The original {@code Finding} JSON is
     * inlined verbatim so the model can ground its reasoning.
     *
     * @param findingJson  full finding record (Gson serialised)
     */
    public static String user(JsonObject findingJson) {
        JsonArray arr = new JsonArray();
        arr.add(findingJson);
        return
                "Please triage the following finding. Use the tools listed in your "
                + "system prompt to load more context if anything is unclear.\n\n"
                + "FINDING:\n"
                + arr.toString()
                + "\n\n"
                + "When you have decided, call the confirm_verdict tool with:\n"
                + "  verdict    : one of CONFIRMED | FALSE_POSITIVE | NEEDS_MORE_INFO | UNREACHABLE\n"
                + "  confidence : a number in [0.0, 1.0]\n"
                + "  reasoning  : a one-paragraph English explanation\n"
                + "  evidence   : optional array of strings (snippets, file:line cites).\n";
    }
}
