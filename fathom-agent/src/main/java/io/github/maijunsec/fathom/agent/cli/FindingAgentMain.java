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
package io.github.maijunsec.fathom.agent.cli;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonObject;
import io.github.maijunsec.fathom.agent.llm.LlmClient;
import io.github.maijunsec.fathom.agent.llm.NoopLlmClient;
import io.github.maijunsec.fathom.agent.llm.OpenAiCompatibleClient;
import io.github.maijunsec.fathom.agent.loop.AgentConfig;
import io.github.maijunsec.fathom.agent.triage.FindingTriager;
import io.github.maijunsec.fathom.agent.tool.ToolRegistry;
import io.github.maijunsec.fathom.agent.tool.confirm_verdict.ConfirmVerdictTool;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Command-line entry point for the Finding triager.
 *
 * <p>Usage:</p>
 * <pre>
 *   # Mode 1 — read a single Finding from a file and write the verdict to stdout.
 *   java cli.io.github.maijunsec.fathom.agent.FindingAgentMain finding.json
 *
 *   # Mode 2 — pipe the Finding JSON via stdin (recommended).
 *   cat finding.json | java cli.io.github.maijunsec.fathom.agent.FindingAgentMain
 * </pre>
 *
 * <p>Environment overrides:</p>
 * <ul>
 *   <li>{@code OPENAI_BASE_URL} — required for live LLM calls.</li>
 *   <li>{@code OPENAI_API_KEY}  — optional for local servers.</li>
 *   <li>{@code FATHOM_AGENT_MODEL} — defaults to {@code "gpt-4o-mini"}.</li>
 *   <li>{@code FATHOM_AGENT_OFFLINE} — when {@code "1"}, run with the
 *       {@link NoopLlmClient} instead of HTTP.</li>
 * </ul>
 *
 * <p>Output (single line of pretty-printed JSON, plus a transcript
 * on stderr):</p>
 *
 * <pre>
 * {
 *   "verdict": "CONFIRMED",
 *   "confidence": 0.86,
 *   "reasoning": "...",
 *   "model": "gpt-4o-mini",
 *   "finishReason": "stop"
 * }
 * </pre>
 */
public final class FindingAgentMain {

    private static final Logger LOG = Logger.getLogger(FindingAgentMain.class.getName());
    private static final Gson GSON = new GsonBuilder().setPrettyPrinting().create();

    public static void main(String[] args) throws IOException {
        String input;
        Path inputFile;
        if (args.length == 0) {
            inputFile = null;
            input = readStdin();
        } else {
            inputFile = Path.of(args[0]);
            if (!Files.exists(inputFile)) {
                System.err.println("input file not found: " + inputFile);
                System.exit(2);
                return;
            }
            input = Files.readString(inputFile, StandardCharsets.UTF_8);
        }
        if (input == null || input.isBlank()) {
            System.err.println("no input provided — pass a Finding JSON path or pipe via stdin");
            System.exit(2);
            return;
        }

        // Parse the Finding — wire DTO ignores unbound fields.
        io.github.maijunsec.fathom.reporter.Finding finding;
        try {
            finding = FindingTriager.readFinding(new java.io.StringReader(input));
        } catch (RuntimeException re) {
            System.err.println("could not parse the Finding JSON: " + re.getMessage());
            System.exit(2);
            return;
        }
        if (finding == null) {
            System.err.println("could not parse the Finding JSON — exiting");
            System.exit(2);
            return;
        }

        boolean offline = "1".equals(System.getenv("FATHOM_AGENT_OFFLINE"));
        String modelName = System.getenv().getOrDefault(
                "FATHOM_AGENT_MODEL", "gpt-4o-mini");

        ConfirmVerdictTool confirm = new ConfirmVerdictTool();
        ToolRegistry tools = FindingTriager.defaultTools(
                confirm,
                new io.github.maijunsec.fathom.reporter.FindingReporter());

        LlmClient llm;
        if (offline) {
            LOG.warning("FATHOM_AGENT_OFFLINE=1 — running with NoopLlmClient");
            llm = NoopLlmClient.of(
                    "OFFLINE — no LLM available; verdict not produced.");
        } else {
            String base = System.getenv("OPENAI_BASE_URL");
            if (base == null || base.isBlank()) {
                System.err.println("OPENAI_BASE_URL not set; "
                        + "set FATHOM_AGENT_OFFLINE=1 for a dry run.");
                System.exit(2);
                return;
            }
            String key = System.getenv("OPENAI_API_KEY");
            llm = new OpenAiCompatibleClient(
                    base, key, Duration.ofSeconds(60));
        }

        AgentConfig cfg = AgentConfig.defaults(modelName);
        FindingTriager triager = new FindingTriager(cfg, tools, confirm, llm);
        FindingTriager.Outcome out = triager.triage(finding);

        JsonObject body = new JsonObject();
        body.addProperty("verdict",     out.verdict().name());
        body.addProperty("confidence",  out.verdict().confidence());
        body.addProperty("reasoning",   out.verdict().reasoning());
        body.addProperty("model",       modelName);
        body.addProperty("finishReason","stop");
        body.addProperty("inputFile",   inputFile == null ? "<stdin>" : inputFile.toString());

        System.out.println(GSON.toJson(body));
        if (LOG.isLoggable(Level.FINE)) {
            LOG.fine("transcript: " + out.transcript().messages().size() + " messages");
        }
    }

    private static String readStdin() throws IOException {
        if (System.in == null) return "";
        byte[] all = System.in.readAllBytes();
        return new String(all, StandardCharsets.UTF_8);
    }
}
