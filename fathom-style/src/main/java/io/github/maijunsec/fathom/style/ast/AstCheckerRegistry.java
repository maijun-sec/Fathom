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

import java.io.File;
import java.io.IOException;
import java.net.URL;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Predicate;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.regex.Pattern;

/**
 * Registry of {@link AstChecker} implementations with dynamic loading support.
 *
 * <p><b>Ported from</b> {@code plumb-style/src/main/java/org/plumb/style/AstCheckerRegistry.java}.</p>
 *
 * <p>Three loading modes, exactly as in Plumb:</p>
 * <ul>
 *   <li>{@link #builtins()} - register every checker on the classpath;</li>
 *   <li>{@link #load(String...)} - register by glob on the simple class name;</li>
 *   <li>{@link #byCategory(String...)} - register by the category the checker
 *       lives in.</li>
 * </ul>
 *
 * <p><b>Where the category comes from.</b> Plumb cannot recover a checker's
 * category from the compiled classpath (Maven flattens the class files into
 * one package directory), so Plumb bakes the mapping into a generated
 * {@code CheckerCategories} class. Fathom keeps the checkers in real
 * sub-packages and Maven preserves them in {@code target/classes}, so the
 * category is read straight off the package path during the scan: no
 * generated table to keep in sync with the source tree.</p>
 */
public final class AstCheckerRegistry {

    /** The package the scan starts from. */
    public static final String PACKAGE = "io.github.maijunsec.fathom.style";

    private final List<AstChecker> checks = new ArrayList<>();

    public AstCheckerRegistry() {}

    public AstCheckerRegistry register(AstChecker c) {
        checks.add(Objects.requireNonNull(c));
        return this;
    }

    /** Every registered checker, including the disabled ones. */
    public List<AstChecker> all() {
        return Collections.unmodifiableList(checks);
    }

    /**
     * The registered checkers that take part in a run (the ones whose
     * {@link AstChecker#enabled()} is {@code true}).
     */
    public List<AstChecker> enabledList() {
        List<AstChecker> out = new ArrayList<>(checks.size());
        for (AstChecker c : checks) {
            if (isEnabled(c)) out.add(c);
        }
        return Collections.unmodifiableList(out);
    }

    /** Register every checker found on the classpath. */
    public AstCheckerRegistry builtins() {
        for (Class<? extends AstChecker> cls : discoverAvailable().values()) {
            tryRegister(cls);
        }
        return this;
    }

    /**
     * Register only the checkers whose simple class name matches one of the
     * given glob patterns ({@link Pattern#compile(String)} syntax).
     *
     * <pre>
     *   r.load("Literal.*")     // all literal rules
     *   r.load("OctalConstantChecker")   // exactly one
     * </pre>
     */
    public AstCheckerRegistry load(String... patterns) {
        if (patterns == null || patterns.length == 0) return this;
        List<Pattern> compiled = new ArrayList<>(patterns.length);
        for (String p : patterns) compiled.add(Pattern.compile(p));
        Predicate<String> match = name -> {
            for (Pattern p : compiled) {
                if (p.matcher(name).matches()) return true;
            }
            return false;
        };
        for (Map.Entry<String, Class<? extends AstChecker>> e : discoverAvailable().entrySet()) {
            if (match.test(e.getKey())) tryRegister(e.getValue());
        }
        return this;
    }

    /**
     * Register only the checkers that live in the named categories.
     *
     * <p>The category of a checker is the package segment under
     * {@code io.github.maijunsec.fathom.style} - {@code io.github.maijunsec.fathom.style.checks.misra.X}
     * is in category {@code misra}.</p>
     */
    public AstCheckerRegistry byCategory(String... categories) {
        if (categories == null || categories.length == 0) return this;
        Set<String> wanted = new HashSet<>();
        for (String c : categories) wanted.add(c.toLowerCase());
        Map<String, Class<? extends AstChecker>> avail = discoverAvailable();
        for (Map.Entry<String, String> e : categoryOf().entrySet()) {
            if (wanted.contains(e.getValue().toLowerCase())) {
                Class<? extends AstChecker> cls = avail.get(e.getKey());
                if (cls == null) continue;
                tryRegister(cls);
            }
        }
        return this;
    }

    /** The names of the registered checkers, sorted. */
    public Set<String> registeredNames() {
        Set<String> s = new TreeSet<>();
        for (AstChecker c : checks) s.add(c.getClass().getSimpleName());
        return s;
    }

    /** The rule ids of the registered checkers, sorted. */
    public Set<String> registeredRuleIds() {
        Set<String> s = new TreeSet<>();
        for (AstChecker c : checks) s.add(c.ruleId());
        return s;
    }

    /** All available class simple names, sorted. */
    public static List<String> listAvailable() {
        return new ArrayList<>(discoverAvailable().keySet());
    }

    /** Diagnostic: how many checkers sit in each category. */
    public static Map<String, Integer> categoryHistogram() {
        Map<String, Integer> hist = new java.util.TreeMap<>();
        for (Map.Entry<String, String> e : categoryOf().entrySet()) {
            hist.merge(e.getValue(), 1, Integer::sum);
        }
        return hist;
    }

    // ─────────────────────────── internals ───────────────────────────

    private void tryRegister(Class<? extends AstChecker> cls) {
        try {
            register(cls.getDeclaredConstructor().newInstance());
        } catch (ReflectiveOperationException ex) {
            // A checker without a no-argument constructor is a decorator
            // or a helper, not a rule: skip it rather than failing the
            // whole registration.
        }
    }

    private static boolean isEnabled(AstChecker c) {
        try {
            return c.enabled();
        } catch (RuntimeException ex) {
            return true;
        }
    }

    /**
     * Discover every {@link AstChecker} implementation on the classpath
     * under {@code io/github/maijunsec/fathom/style/**}. Cached after the first call.
     */
    private static Map<String, Class<? extends AstChecker>> discoverAvailable() {
        if (AVAILABLE != null) return AVAILABLE;
        synchronized (AstCheckerRegistry.class) {
            if (AVAILABLE != null) return AVAILABLE;
            Map<String, Class<? extends AstChecker>> found = new LinkedHashMap<>();
            ClassLoader cl = Thread.currentThread().getContextClassLoader();
            if (cl == null) cl = AstCheckerRegistry.class.getClassLoader();
            String pkgPath = PACKAGE.replace('.', '/') + "/";
            try {
                Enumeration<URL> roots = cl.getResources(pkgPath);
                while (roots.hasMoreElements()) {
                    URL root = roots.nextElement();
                    String protocol = root.getProtocol();
                    if ("file".equals(protocol)) {
                        File dir = new File(URLDecoder.decode(root.getFile(), StandardCharsets.UTF_8));
                        scanDir(dir, "", found);
                    } else if ("jar".equals(protocol)) {
                        String spec = root.getPath();
                        int bang = spec.indexOf("!/");
                        if (bang < 0) continue;
                        String jarPath = spec.substring(5, bang);
                        try (JarFile jar = new JarFile(
                                URLDecoder.decode(jarPath, StandardCharsets.UTF_8))) {
                            Enumeration<JarEntry> en = jar.entries();
                            while (en.hasMoreElements()) {
                                String name = en.nextElement().getName();
                                if (name.startsWith(pkgPath)
                                        && name.endsWith(".class")
                                        && !name.contains("$")) {
                                    registerClass(name, found);
                                }
                            }
                        }
                    }
                }
            } catch (IOException ex) {
                throw new IllegalStateException("Failed to discover AST checkers", ex);
            }
            AVAILABLE = found;
            return found;
        }
    }

    private static void scanDir(File dir, String prefix,
                                Map<String, Class<? extends AstChecker>> found) {
        if (!dir.isDirectory()) return;
        File[] files = dir.listFiles();
        if (files == null) return;
        for (File f : files) {
            String name = f.getName();
            if (f.isDirectory()) {
                scanDir(f, prefix.isEmpty() ? name : prefix + "/" + name, found);
            } else if (name.endsWith(".class") && !name.contains("$")) {
                registerClass(prefix.isEmpty() ? name : prefix + "/" + name, found);
            }
        }
    }

    private static void registerClass(String pathInPackage,
                                      Map<String, Class<? extends AstChecker>> found) {
        String fqn = PACKAGE + "." + pathInPackage.replace('/', '.');
        // Strip the ".class" suffix.
        fqn = fqn.substring(0, fqn.length() - ".class".length());
        try {
            Class<?> cls = Class.forName(fqn);
            if (AstChecker.class.isAssignableFrom(cls)
                    && !cls.isInterface()
                    && !java.lang.reflect.Modifier.isAbstract(cls.getModifiers())) {
                @SuppressWarnings("unchecked")
                Class<? extends AstChecker> casted = (Class<? extends AstChecker>) cls;
                found.put(cls.getSimpleName(), casted);
            }
        } catch (ClassNotFoundException | LinkageError ex) {
            // Not on the classpath, or not loadable - skip it.
        }
    }

    /**
     * The category of every discoverable checker, keyed by simple class name.
     *
     * <p>The category comes from the generated rule catalogue
     * ({@code /ast-rule-catalog.txt}), which is the single source of truth for
     * the rule set: one line per rule, {@code <rule-id>\t<class-name>\t<category>}.
     * Reading it here means the category table cannot drift away from the
     * rule implementations - there is one table, not two.</p>
     */
    private static Map<String, String> categoryOf() {
        if (CATEGORY_OF != null) return CATEGORY_OF;
        synchronized (AstCheckerRegistry.class) {
            if (CATEGORY_OF != null) return CATEGORY_OF;
            Map<String, String> cats = new LinkedHashMap<>();
            for (Map.Entry<String, Class<? extends AstChecker>> e : discoverAvailable().entrySet()) {
                String cat = catalogueCategory(e.getKey());
                cats.put(e.getKey(), cat == null ? "general" : cat);
            }
            CATEGORY_OF = cats;
            return CATEGORY_OF;
        }
    }

    /** The catalogue resource holding the rule inventory. */
    public static final String CATALOGUE_RESOURCE = "/ast-rule-catalog.txt";

    /** The category of a checker class name, or {@code null} when unknown. */
    public static String catalogueCategory(String className) {
        if (className == null) return null;
        java.io.InputStream in = AstCheckerRegistry.class
                .getResourceAsStream(CATALOGUE_RESOURCE);
        if (in == null) return null;
        try (java.io.BufferedReader reader = new java.io.BufferedReader(
                new java.io.InputStreamReader(in, StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                if (line.isEmpty() || line.startsWith("#")) continue;
                String[] parts = line.split("\t");
                if (parts.length < 3) continue;
                if (parts[1].equals(className)) return parts[2];
            }
        } catch (IOException ex) {
            return null;
        }
        return null;
    }

    private static volatile Map<String, Class<? extends AstChecker>> AVAILABLE;
    private static volatile Map<String, String> CATEGORY_OF;
}
