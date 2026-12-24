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
/**
 * LLM-driven triage loop over findings produced by the fathom static
 * analyzer.
 *
 * <p>The pipeline this module plugs into:</p>
 * <pre>
 *   C/C++ source
 *        │  fathom-parser
 *        ▼
 *   IASTTranslationUnit
 *        │  fathom-tac
 *        ▼
 *   TAC IR  ─►  fathom-dfa  ─►  FindingReporter
 *                                    │
 *                                    ▼
 *                              fathom-reporter
 *                                    │
 *                                    ▼  report.json
 *                              <b>fathom-agent</b>   ◄── you are here
 *                                    │
 *                                    ▼  verdict.json
 *                              downstream CI / IDE
 * </pre>
 *
 * <p>Sub-packages:</p>
 * <ul>
 *   <li>{@link io.github.maijunsec.fathom.agent.loop} — agent runtime (AgentLoop,
 *       AgentConfig, ConversationContext).</li>
 *   <li>{@link io.github.maijunsec.fathom.agent.message} — wire format for the LLM
 *       (sealed Message hierarchy: System / User / Assistant / Tool).</li>
 *   <li>{@link io.github.maijunsec.fathom.agent.tool} — Tool&lt;M&gt; interface, registry,
 *       and the bundled tools (ast-grep, read, grep, list-findings,
 *       inspect-tac, verify-finding, confirm-verdict).</li>
 *   <li>{@link io.github.maijunsec.fathom.agent.llm} — LlmClient interface and an
 *       OpenAI-compatible HttpClient implementation.</li>
 *   <li>{@link io.github.maijunsec.fathom.agent.triage} — finding replay + triager
 *       glue (SystemPrompts, FindingReplay, FindingTriager).</li>
 *   <li>{@link io.github.maijunsec.fathom.agent.cli} — FindingAgentMain entry point.</li>
 * </ul>
 */
package io.github.maijunsec.fathom.agent;
