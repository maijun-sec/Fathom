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
package io.github.maijunsec.fathom.agent.llm;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import io.github.maijunsec.fathom.agent.message.LlmResponse;
import io.github.maijunsec.fathom.agent.message.Message;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * OpenAI Chat-Completions-compatible HTTP adapter. Speaks the wire
 * format that OpenAI, DeepSeek, Moonshot/Kimi, Zhipu, Ollama
 * (with {@code /v1/} prefix), vLLM, and LM Studio all publish.
 *
 * <p>Configure via:</p>
 * <ul>
 *   <li>{@code baseUrl} — e.g., {@code "https://api.openai.com/v1"}</li>
 *   <li>{@code apiKey}  — bearer token (omit for local servers)</li>
 *   <li>{@code timeout} — per-request HTTP timeout</li>
 * </ul>
 *
 * <p>Threads: this class shares a single {@link HttpClient} across
 * calls; reuse a single instance across many {@link #chat} calls.</p>
 */
public final class OpenAiCompatibleClient implements LlmClient {

    private final String baseUrl;
    private final String apiKey;
    private final Duration timeout;
    private final HttpClient http;
    private final Gson gson;

    public OpenAiCompatibleClient(String baseUrl, String apiKey, Duration timeout) {
        this.baseUrl = Objects.requireNonNull(baseUrl, "baseUrl")
                .replaceAll("/+$", ""); // strip trailing slash
        this.apiKey  = apiKey; // may be null for local servers
        this.timeout = Objects.requireNonNull(timeout, "timeout");
        this.http = HttpClient.newBuilder()
                .connectTimeout(timeout)
                .build();
        this.gson = new GsonBuilder().disableHtmlEscaping().create();
    }

    /** Convenience: read config from env vars {@code OPENAI_BASE_URL},
     *  {@code OPENAI_API_KEY}. */
    public static OpenAiCompatibleClient fromEnv(Duration timeout) {
        String base = Objects.requireNonNull(
                System.getenv("OPENAI_BASE_URL"),
                "OPENAI_BASE_URL env not set");
        String key  = System.getenv("OPENAI_API_KEY"); // optional
        return new OpenAiCompatibleClient(base, key, timeout);
    }

    @Override
    public LlmResponse chat(
            List<Message> messages,
            List<Map<String, Object>> tools,
            String model,
            double temperature) throws LlmException {

        Objects.requireNonNull(messages, "messages");
        Objects.requireNonNull(model,    "model");

        JsonObject body = buildRequestBody(messages, tools, model, temperature);

        HttpRequest req;
        try {
            HttpRequest.Builder b = HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/chat/completions"))
                    .timeout(timeout)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(
                            gson.toJson(body), StandardCharsets.UTF_8));
            if (apiKey != null && !apiKey.isBlank()) {
                b.header("Authorization", "Bearer " + apiKey);
            }
            req = b.build();
        } catch (RuntimeException e) {
            throw new LlmException("failed to build request", e);
        }

        HttpResponse<String> resp;
        try {
            resp = http.send(req, HttpResponse.BodyHandlers.ofString(
                    StandardCharsets.UTF_8));
        } catch (IOException | InterruptedException e) {
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            throw new LlmException("transport failed: " + e.getMessage(), e);
        }

        if (resp.statusCode() / 100 != 2) {
            throw LlmException.http(resp.statusCode(),
                    truncate(resp.body(), 512));
        }
        return parseResponse(resp.body());
    }

    /** Build the {@code POST /chat/completions} JSON body. */
    JsonObject buildRequestBody(
            List<Message> messages,
            List<Map<String, Object>> tools,
            String model,
            double temperature) {

        JsonObject root = new JsonObject();
        root.addProperty("model", model);
        root.addProperty("temperature", clampTemperature(temperature));
        root.addProperty("stream", false);

        // Convert messages using the canonical helper from Message.
        JsonArray wireMessages = new JsonArray();
        for (Map<String, Object> m : Message.toWire(messages)) {
            JsonObject e = new JsonObject();
            for (Map.Entry<String, Object> kv : m.entrySet()) {
                e.add(kv.getKey(), gson.toJsonTree(kv.getValue()));
            }
            wireMessages.add(e);
        }
        root.add("messages", wireMessages);

        if (tools != null && !tools.isEmpty()) {
            JsonArray arr = new JsonArray();
            for (Map<String, Object> t : tools) {
                JsonObject e = new JsonObject();
                for (Map.Entry<String, Object> kv : t.entrySet()) {
                    e.add(kv.getKey(), gson.toJsonTree(kv.getValue()));
                }
                arr.add(e);
            }
            root.add("tools", arr);
        }
        return root;
    }

    /** Parse the OpenAI-style response into our {@link LlmResponse}. */
    LlmResponse parseResponse(String body) throws LlmException {
        Objects.requireNonNull(body, "body");
        JsonObject root;
        try {
            root = gson.fromJson(body, JsonObject.class);
        } catch (RuntimeException e) {
            throw new LlmException("malformed response: " + e.getMessage(), e);
        }
        if (!root.has("choices") || root.getAsJsonArray("choices").isEmpty()) {
            throw new LlmException("response has no choices: " + truncate(body, 200));
        }
        JsonObject choice0 = root.getAsJsonArray("choices").get(0).getAsJsonObject();
        JsonObject msg = choice0.getAsJsonObject("message");

        String content = msg.has("content") && !msg.get("content").isJsonNull()
                ? msg.get("content").getAsString()
                : "";
        String finish = choice0.has("finish_reason")
                && !choice0.get("finish_reason").isJsonNull()
                ? choice0.get("finish_reason").getAsString()
                : "stop";

        List<Message.ToolCall> calls = new ArrayList<>();
        if (msg.has("tool_calls") && msg.get("tool_calls").isJsonArray()) {
            for (var el : msg.getAsJsonArray("tool_calls")) {
                JsonObject tc = el.getAsJsonObject();
                String id   = tc.get("id").getAsString();
                String type = tc.has("type") ? tc.get("type").getAsString() : "function";
                if (!"function".equals(type)) {
                    continue;
                }
                JsonObject fn = tc.getAsJsonObject("function");
                String name      = fn.get("name").getAsString();
                String argsRaw   = fn.get("arguments").isJsonNull()
                        ? "{}" : fn.get("arguments").getAsString();
                calls.add(new Message.ToolCall(id, name, argsRaw));
            }
        }

        return new LlmResponse(content, calls, finish);
    }

    private static double clampTemperature(double t) {
        if (Double.isNaN(t))     return 0.0;
        if (t < 0.0)             return 0.0;
        if (t > 2.0)             return 2.0;
        return t;
    }

    private static String truncate(String s, int max) {
        if (s == null) return "";
        if (s.length() <= max) return s;
        return s.substring(0, max - 3) + "...";
    }
}
