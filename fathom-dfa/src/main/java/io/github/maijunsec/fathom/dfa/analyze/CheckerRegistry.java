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
package io.github.maijunsec.fathom.dfa.analyze;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.ServiceLoader;

/**
 * Discovers and organizes which checkers run in a single analysis run. The engine
 * resolves each checker instance exactly once, feeds them into the lifecycle hooks,
 * and runs them in registration order (so finding emission order is also deterministic).
 *
 * <h2>Discovery mechanisms</h2>
 *
 * <p>SPI: pass a comma-separated list of fully qualified class names via the system
 * property {@code io.github.maijunsec.fathom.dfa.checkers}. Each class must have a public no-arg
 * constructor and implement {@link Checker}.</p>
 *
 * <p>Programmatic: use {@link #builder()} to add by class or by instance:</p>
 * <pre>
 *   CheckerRegistry r = CheckerRegistry.builder()
 *           .add(NullPtrDereferenceChecker.class)
 *           .add(new MyCustomChecker())
 *           .build();
 * </pre>
 */
public final class CheckerRegistry {

    private final List<Checker> checkers;
    private final Map<String, Checker> byId;

    private CheckerRegistry(List<Checker> checkers) {
        this.checkers = List.copyOf(checkers);
        this.byId = new LinkedHashMap<>();
        for (Checker c : this.checkers) {
            Checker prev = byId.put(c.id(), c);
            if (prev != null) {
                throw new IllegalStateException(
                        "duplicate checker id: " + c.id()
                                + " (registered by both "
                                + prev.getClass().getName()
                                + " and " + c.getClass().getName() + ")");
            }
        }
    }

    public List<Checker> checkers() { return checkers; }

    public Checker byId(String id) { return byId.get(id); }

    public int size() { return checkers.size(); }

    /** Create a new empty builder. */
    public static Builder builder() { return new Builder(); }

    /** Empty registry: no checkers will run. For tests. */
    public static CheckerRegistry empty() {
        return new CheckerRegistry(Collections.emptyList());
    }

    /** Discover checkers via the system property {@code io.github.maijunsec.fathom.dfa.checkers}. */
    public static CheckerRegistry fromSystemProperty() {
        String spec = System.getProperty("io.github.maijunsec.fathom.dfa.checkers", "");
        if (spec.isBlank()) return empty();
        Builder b = builder();
        for (String name : spec.split(",")) {
            String trimmed = name.trim();
            if (trimmed.isEmpty()) continue;
            try {
                Class<?> cls = Class.forName(trimmed);
                if (!Checker.class.isAssignableFrom(cls)) {
                    throw new IllegalStateException(
                            trimmed + " does not implement Checker");
                }
                b.addClass(cls.asSubclass(Checker.class));
            } catch (ClassNotFoundException e) {
                throw new IllegalStateException(
                        "Cannot find checker class: " + trimmed, e);
            }
        }
        return b.build();
    }

    /** ServiceLoader-based discovery (for future JAR-packaged checkers). */
    public static CheckerRegistry viaServiceLoader() {
        Builder b = builder();
        for (Checker c : ServiceLoader.load(Checker.class)) {
            b.addInstance(c);
        }
        return b.build();
    }

    /** Mutable builder. */
    public static final class Builder {
        private final List<Checker> checkers = new ArrayList<>();

        public Builder addClass(Class<? extends Checker> cls) {
            try {
                checkers.add(cls.getDeclaredConstructor().newInstance());
            } catch (ReflectiveOperationException e) {
                throw new IllegalStateException(
                        "Cannot instantiate " + cls.getName()
                                + " (requires a public no-arg constructor)", e);
            }
            return this;
        }

        public Builder addInstance(Checker c) {
            checkers.add(Objects.requireNonNull(c, "c"));
            return this;
        }

        public CheckerRegistry build() {
            return new CheckerRegistry(checkers);
        }
    }
}
