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
package io.github.maijunsec.fathom.style.ast;

import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Properties;

/**
 * How strong the verdict of an AST rule is.
 *
 * <p>A rule that runs on the syntax tree can only decide what the syntax
 * tree says. For most weaknesses that is the whole weakness. For some it is
 * a stand-in: the rule sees the shape of the code, while the weakness
 * itself is about a value, an alias, a path condition or a fact from another
 * function. A third group cannot be decided from the syntax tree at all and
 * belongs to the dataflow track.</p>
 *
 * <p>The class of every rule is recorded in
 * {@code /ast-rule-soundness.properties}, so the distinction is data rather
 * than folklore, and the test suite checks that no rule is left unclassified.
 * </p>
 *
 * <p><b>Ported from</b> nothing: this is Fathom-native. It exists because the
 * rules of this module come from two different worlds - a standard clause
 * that reads like a shape, and a weakness whose verdict needs a value - and
 * a reader of a finding needs to know which one they are looking at.</p>
 */
public enum RuleSoundness {

    /**
     * The verdict follows from the syntax tree alone: the shape of the node,
     * the syntactic text, the declarations visible in the same translation
     * unit, and the syntactic order of the statements.
     */
    SOUND("sound"),

    /**
     * The rule decides a syntactic stand-in for a weakness whose sound
     * verdict needs a value or a flow fact. The rule is a useful heuristic,
     * but a finding of this class is not the weakness - it is the shape the
     * weakness usually has.
     */
    SHAPE("shape"),

    /**
     * The rule cannot be decided from the syntax tree at all. The weakness
     * needs a value, an alias, a path condition or a fact from another
     * function or translation unit, which is the dataflow track's job.
     */
    DFA("dfa"),

    /**
     * The rule does not decide the weakness it claims. Its criterion decides
     * something else, or the wrong side of its clause, so its findings are not
     * evidence of the weakness. A rule of this class is not a stand-in for the
     * weakness - it is a defect, and it has to be rewritten before its output
     * can be read as anything.
     */
    BROKEN("broken");

    private final String key;

    RuleSoundness(String key) {
        this.key = key;
    }

    /** The lower-case key used in the properties file. */
    public String key() {
        return key;
    }

    /**
     * The class with this key, or {@code null} when the key is unknown.
     *
     * @param key the key as written in the properties file
     * @return the class, or {@code null}
     */
    public static RuleSoundness fromKey(String key) {
        if (key == null) return null;
        String trimmed = key.trim().toLowerCase(java.util.Locale.ROOT);
        for (RuleSoundness value : values()) {
            if (value.key.equals(trimmed)) return value;
        }
        return null;
    }

    /**
     * Load the soundness class of every rule from a properties resource.
     *
     * @param resource the classpath resource holding {@code rule-id = class}
     * @return the class of every rule in the file, in file order
     * @throws IOException when the resource cannot be read
     */
    public static Map<String, RuleSoundness> loadAll(String resource) throws IOException {
        Map<String, RuleSoundness> out = new LinkedHashMap<>();
        try (InputStream in = RuleSoundness.class.getResourceAsStream(resource)) {
            if (in == null) return Collections.emptyMap();
            Properties properties = new Properties();
            try (InputStreamReader reader = new InputStreamReader(in, StandardCharsets.UTF_8)) {
                properties.load(reader);
            }
            for (String name : properties.stringPropertyNames()) {
                RuleSoundness value = fromKey(properties.getProperty(name));
                if (value != null) {
                    out.put(name, value);
                }
            }
        }
        return out;
    }
}
