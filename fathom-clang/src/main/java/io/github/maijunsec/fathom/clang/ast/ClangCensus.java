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
package io.github.maijunsec.fathom.clang.ast;

import java.util.LinkedHashMap;
import java.util.Map;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

/**
 * R246: the census of the constructs of one translation unit.
 *
 * <p>The coverage matrix (R618) measures a curated list of known
 * constructs: it says whether construct X of the list made it into the
 * TAC.  This census works the other way round — it looks at <em>every</em>
 * construct of a translation unit and says how many of them reached the
 * TAC.</p>
 *
 * <p>Three kinds of loss, in decreasing order of silence:</p>
 * <ul>
 *   <li><b>not recognised</b> — the front end does not know this cursor
 *       kind, so the construct did not reach the TAC;</li>
 *   <li><b>crashed</b> — the front end threw while translating it;</li>
 *   <li><b>never looked at</b> — the front end never looked at the
 *       cursor at all, so the whole subtree went with it and nothing
 *       said so.</li>
 * </ul>
 */
public record ClangCensus(int visited,
                          Map<String, Integer> notRecognised,
                          Map<String, Integer> crashed,
                          Map<String, Integer> inFile,
                          Map<String, Integer> visitedByKind,
                          /**
                           * The kinds the file holds that the translator
                           * never even looked at.
                           *
                           * <p>Some of them are legitimately not
                           * translated — a type reference is a type, not a
                           * value — so this list has to be read, not
                           * counted.</p>
                           *
                           * <p>The worker counts these itself, by walking
                           * the cursor tree and asking which cursors the
                           * translator never visited.  It used to be
                           * inferred from the two counts, which is a
                           * guess: the translator may visit a different
                           * number of cursors of a kind than the file
                           * holds.  One source of truth, not two.</p>
                           */
                          Map<String, Integer> neverLookedAt) {

    /** The census of a translation unit that reported none. */
    public static final ClangCensus EMPTY =
            new ClangCensus(0, Map.of(), Map.of(), Map.of(), Map.of(), Map.of());

    public ClangCensus {
        notRecognised = Map.copyOf(notRecognised);
        crashed = Map.copyOf(crashed);
        inFile = Map.copyOf(inFile);
        visitedByKind = Map.copyOf(visitedByKind);
        neverLookedAt = Map.copyOf(neverLookedAt);
    }

    /** Read the census out of the worker's answer. */
    public static ClangCensus fromJson(JsonObject json) {
        return new ClangCensus(
                json.has("visited") ? json.get("visited").getAsInt() : 0,
                counts(json.getAsJsonObject("notRecognised")),
                counts(json.getAsJsonObject("crashed")),
                counts(json.getAsJsonObject("inFile")),
                counts(json.getAsJsonObject("visitedByKind")),
                counts(json.getAsJsonObject("neverLookedAt")));
    }

    /** The counts of a table of cursor kinds. */
    private static Map<String, Integer> counts(JsonObject json) {
        Map<String, Integer> out = new LinkedHashMap<>();
        if (json == null) {
            return out;
        }
        for (String kind : json.keySet()) {
            JsonElement element = json.get(kind);
            int count;
            if (element.isJsonObject() && element.getAsJsonObject().has("count")) {
                count = element.getAsJsonObject().get("count").getAsInt();
            } else {
                count = element.getAsInt();
            }
            out.put(kind, count);
        }
        return out;
    }

    /** The constructs that did not reach the TAC, counted. */
    public int lost() {
        int total = 0;
        for (int count : notRecognised.values()) {
            total += count;
        }
        for (int count : crashed.values()) {
            total += count;
        }
        return total;
    }

    /**
     * True when the translator recognised everything it looked at.
     *
     * <p>This says nothing about the constructs it never looked at; see
     * {@link #neverLookedAt()}.</p>
     */
    public boolean recognisedEverything() {
        return notRecognised.isEmpty() && crashed.isEmpty();
    }
}
