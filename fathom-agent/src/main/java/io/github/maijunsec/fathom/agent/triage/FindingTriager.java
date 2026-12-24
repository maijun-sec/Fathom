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

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonObject;
import io.github.maijunsec.fathom.agent.llm.LlmClient;
import io.github.maijunsec.fathom.agent.loop.AgentConfig;
import io.github.maijunsec.fathom.agent.loop.AgentLoop;
import io.github.maijunsec.fathom.agent.loop.ConversationContext;
import io.github.maijunsec.fathom.agent.message.Message;
import io.github.maijunsec.fathom.agent.tool.ToolRegistry;
import io.github.maijunsec.fathom.agent.tool.astgrep.AstGrepTool;
import io.github.maijunsec.fathom.agent.tool.confirm_verdict.ConfirmVerdictTool;
import io.github.maijunsec.fathom.agent.tool.grep.GrepTool;
import io.github.maijunsec.fathom.agent.tool.inspect_tac.InspectTacTool;
import io.github.maijunsec.fathom.agent.tool.list_findings.ListFindingsTool;
import io.github.maijunsec.fathom.agent.tool.read.ReadFileTool;
import io.github.maijunsec.fathom.agent.tool.sanitizer.HasSanitizerOnPathTool;
import io.github.maijunsec.fathom.agent.tool.verify_finding.VerifyFindingTool;
import io.github.maijunsec.fathom.reporter.Finding;

import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Objects;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Glue layer between the {@link Finding} pipeline and the
 * {@link AgentLoop}. The triager:
 *
 * <ol>
 *   <li>serialises the suspect {@link Finding} to JSON;</li>
 *   <li>seeds the {@link ConversationContext} with a system +
 *       user prompt built by {@link SystemPrompts};</li>
 *   <li>runs the loop against the configured {@code LlmClient};</li>
 *   <li>captures the verdict from {@link ConfirmVerdictTool} and
 *       returns it as a {@link Verdict}.</li>
 * </ol>
 *
 * <p>The class is stateless. Instances are cheap to build and
 * safe to share; callers construct a fresh one per finding.</p>
 */
public final class FindingTriager {

    private static final Logger LOG = Logger.getLogger(FindingTriager.class.getName());
    private static final Gson GSON = new GsonBuilder().setPrettyPrinting().create();

    private final AgentConfig config;
    private final ToolRegistry tools;
    private final ConfirmVerdictTool confirm;
    private final LlmClient llm;

    public FindingTriager(AgentConfig config,
                          ToolRegistry tools,
                          ConfirmVerdictTool confirm,
                          LlmClient llm) {
        this.config  = Objects.requireNonNull(config, "config");
        this.tools   = Objects.requireNonNull(tools, "tools");
        this.confirm = Objects.requireNonNull(confirm, "confirm");
        this.llm     = Objects.requireNonNull(llm, "llm");
    }

    /** Convenience: build the canonical tool roster. */
    public static ToolRegistry defaultTools(ConfirmVerdictTool confirm,
                                            io.github.maijunsec.fathom.reporter.FindingReporter reporter) {
        return ToolRegistry.builder()
                .add(new AstGrepTool())
                .add(new GrepTool())
                .add(new ReadFileTool())
                .add(new InspectTacTool())
                .add(new HasSanitizerOnPathTool())
                .add(new ListFindingsTool())
                .add(new VerifyFindingTool(reporter))
                .add(confirm)
                .build();
    }

    /** Triage one Finding. */
    public Outcome triage(Finding finding) {
        Objects.requireNonNull(finding, "finding");

        JsonObject findingJson = serialiseFinding(finding);
        ConversationContext ctx = new ConversationContext();
        ctx.append(new Message.SystemMessage(
                SystemPrompts.system(tools.describeRoster())));
        ctx.append(new Message.UserMessage(
                SystemPrompts.user(findingJson)));

        AgentLoop loop = new AgentLoop(config, tools);
        AgentLoop.Outcome loopOut = loop.run(ctx, transcript -> {
            try {
                return llm.chat(transcript, tools.toWireTools(),
                        config.model(), config.temperature());
            } catch (Exception e) {
                LOG.log(Level.WARNING, "LLM call failed", e);
                throw new RuntimeException(e);
            }
        });
        JsonObject captured = confirm.consume();
        if (captured == null) {
            return new Outcome(new Verdict.NeedsMoreInfo(0.0,
                    "Agent loop exited (" + loopOut.finishReason()
                            + ") without calling confirm_verdict."), ctx);
        }
        Verdict v = Verdict.fromWire(
                captured.get("verdict").getAsString(),
                captured.has("confidence") ? captured.get("confidence").getAsDouble() : 0.5,
                captured.has("reasoning")  ? captured.get("reasoning").getAsString()  : "");
        return new Outcome(v, ctx);
    }

    /** Convenience: serialise a Finding to a JSON object. */
    static JsonObject serialiseFinding(Finding f) {
        return GSON.toJsonTree(findingToMap(f)).getAsJsonObject();
    }

    static java.util.Map<String, Object> findingToMap(Finding f) {
        java.util.Map<String, Object> m = new java.util.LinkedHashMap<>();
        m.put("kind", f.kind().name());
        m.put("severity", f.severity().name());
        m.put("message", f.message());
        if (f.function() != null) {
            m.put("functionName", f.function().name());
        }
        if (f.atInstruction() != null) {
            m.put("instruction", f.atInstruction().toString());
            m.put("instructionKind", f.atInstruction().getClass().getSimpleName());
        }
        if (f.location() != null) {
            m.put("file", f.location().file());
            m.put("startLine", f.location().startLine());
            m.put("startColumn", f.location().startColumn());
            m.put("endLine", f.location().endLine());
            m.put("endColumn", f.location().endColumn());
            f.location().previewLine().ifPresent(s -> m.put("sourcePreview", s));
        }
        if (f.counterexample() != null) {
            m.put("counterexample", f.counterexample());
        }
        return m;
    }

    /**
     * Output of {@link #triage(Finding)} — the {@link Verdict} plus
     * the full conversation for logging / debugging.
     */
    public record Outcome(Verdict verdict, ConversationContext transcript) {
        public Outcome {
            verdict = verdict == null ? new Verdict.NeedsMoreInfo(0.0,
                    "no verdict produced") : verdict;
        }
    }

    // ──────────────────────────── I/O helpers ────────────────────────────

    /**
     * Read a wire-format Finding JSON object. The wire form is
     * {@link FindingJson}, not {@link Finding}, because the latter
     * carries TAC references that cannot round-trip through JSON.
     */
    public static Finding readFinding(Reader in) {
        Objects.requireNonNull(in, "in");
        return GSON.fromJson(in, FindingJson.class).toFinding();
    }

    public static Finding readFinding(Path file) throws java.io.IOException {
        try (Reader r = Files.newBufferedReader(file, StandardCharsets.UTF_8)) {
            return readFinding(r);
        }
    }
}
