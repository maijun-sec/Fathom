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
package io.github.maijunsec.fathom.dfa.analyze.dataflow;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.dfa.analyze.SinkFamilyRegistry;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

/**
 * R460-4c (2026-08-11): source detection scanner for
 * the Cooddy-style taint framework.
 *
 * <p>The legacy {@code TaintedCheckerBase.initFunction}
 * pre-tags every function param as a taint placeholder
 * and the {@code TaintChecker.initFunction} then
 * over-tags vars that flow from a taint source call.
 * This class is the R460 framework's equivalent: scan
 * a function for taint source calls, and produce a
 * {@code paramInit} map that seeds the appropriate
 * vars as TAINTED.</p>
 *
 * <h3>What gets tainted</h3>
 *
 * <p>For each taint source call (e.g. {@code recv(socket, buf, len, 0)}),
 * the call's TARGET (return value or first arg, depending
 * on convention) is the "destination" of the taint.
 * This scanner seeds the call's target var as TAINTED.</p>
 *
 * <p>For most POSIX sources (recv, read, fread, getenv, ...),
 * the destination is the first argument (the buffer).
 * For some C++ sources (e.g. {@code ifstream::read}), it's
 * a different convention. The scanner uses a simple
 * per-source mapping: the destination arg index.</p>
 *
 * <h3>How to use</h3>
 *
 * <pre>
 *   Map&lt;TacOperand.TacVar, TaintValue&gt; init =
 *       TaintSourceScanner.scan(fn, taint.sources);
 *   DataFlowEngine&lt;TaintValue&gt; engine = ...;
 *   Map&lt;TacOperand.TacVar, TaintValue&gt; facts =
 *       engine.analyzeIntra(fn, init);
 * </pre>
 *
 * <p>The {@code init} map is then passed to
 * {@link DataFlowEngine#analyzeIntra} as the param
 * seed. The engine runs the taint propagation, and
 * the taint flows from the source's destination var
 * to the sink call's arg var.</p>
 */
public class TaintSourceScanner {

    /**
     * For each known source callee, the index of the
     * "destination" argument (the buffer that receives
     * the tainted data). The destination is the arg
     * that gets tainted by the source call. Default
     * is index 0 (most POSIX sources write to arg 0).
     *
     * <p>Built-in conventions for common sources:</p>
     * <ul>
     *   <li>{@code recv, recvfrom, read, fread, WSARecv}:
     *       arg 1 (the buffer; arg 0 is the socket fd)</li>
     *   <li>{@code fgets, gets, fgetc}: arg 0 (the buffer
     *       is the first arg)</li>
     *   <li>{@code getenv}: arg 0 (the env name; the
     *       return value is the tainted string)</li>
     *   <li>{@code fscanf, sscanf}: arg 2+ (the format
     *       specifier's &x args; arg 0 is the stream or
     *       string, arg 1 is the format)</li>
     * </ul>
     */
    public static class SourceDestConvention {
        private final Map<String, Integer> destArgIndex;
        // R460-40 (2026-08-13): sources whose
        // tainted data is the call's RETURN VALUE,
        // not a side-effect arg. e.g. getenv(name)
        // returns a pointer to the env string; the
        // caller assigns it via `data = getenv(...)`.
        // Seeding arg 0 (the env name) was wrong —
        // the env name is a user-controlled literal
        // in Juliet testcases, never tainted. The
        // real taint source is the env value, which
        // the engine reaches via the call target.
        private final Set<String> returnValueSources;
        public SourceDestConvention() {
            this.destArgIndex = new LinkedHashMap<>();
            this.returnValueSources = new LinkedHashSet<>();
            // ── recv-style: arg 1 is the buffer
            install("recv", 1);
            install("recvfrom", 1);
            install("read", 1);
            install("WSARecv", 1);
            install("WSARecvFrom", 1);
            // R460-35: recvmsg(2) writes the message
            // header to its 2nd arg (struct msghdr *).
            install("recvmsg", 1);
            // readv(int fd, const struct iovec *iov,
            // int iovcnt) — arg 0 is the iovec array;
            // the actual buffers are inside. Marking
            // the iovec array as tainted is enough
            // for top-level flow (the actual buffer
            // base is recovered via BaseMap walking).
            install("readv", 0);
            // ── fgets-style: arg 0 is the buffer
            install("fgets", 0);
            install("gets", 0);
            // fread(buf, size, count, file) — arg 0
            // is the destination buffer.
            install("fread", 0);
            // R460-35: fgetws writes to arg 0 buffer
            install("fgetws", 0);
            // R460-35: getline / getdelim take
            // char** (lineptr is modified), so
            // arg 0 is the lineptr address itself.
            // (Real flow needs a special propagator,
            // but seeding arg 0 is a coarse first cut
            // that catches top-level patterns.)
            install("getline", 0);
            install("getdelim", 0);
            // ── getenv: R460-40 (2026-08-13) moved
            // from arg 0 to return-value. The env
            // name in arg 0 is a literal, not a
            // taint source; the taint source is the
            // env value returned by getenv. The
            // engine seeds the call target via
            // RETURN_VALUE convention, then the
            // caller's `data = getenv(...)` Assign
            // propagates from call target to data.
            installReturnValue("getenv");
            // R460-40: same for the wide-char /
            // lower-case variants. getenv_2..4
            // appear in Juliet testcases for the
            // same env-value source.
            installReturnValue("getenv_2");
            installReturnValue("getenv_3");
            installReturnValue("getenv_4");
            // R460-40: tmpnam / tmpnam_r — return
            // value is a pointer to a static buffer
            // holding the generated filename. The
            // caller assigns via `path = tmpnam(NULL)`
            // so the call target is the taint source.
            installReturnValue("tmpnam");
            installReturnValue("tmpnam_r");
            // mktemp / mkstemp / mkstemps are
            // arg 0 in/out (modify the buffer in
            // place). Keep them on arg 0.
            install("mktemp", 0);
            install("mkstemp", 0);
            // ── fscanf / sscanf: arg 0 is stream
            // (or string), arg 1 is format, arg 2+
            // are the &x destinations. Seed arg 2
            // as a coarse approximation.
            install("fscanf", 2);
            install("sscanf", 2);
            // R460-35: scanf / vscanf — arg 0 is
            // format, arg 1+ are destinations.
            install("scanf", 1);
            install("vscanf", 1);
            // R460-35: vfscanf / vsscanf — arg 0
            // is FILE* / string, arg 1 is format,
            // arg 2+ are destinations.
            install("vfscanf", 2);
            install("vsscanf", 2);
            // R460-35: Juliet's _2 / _3 / _4 / _5
            // aliases for fgets/recv/scanf family
            // (Juliet wraps calls in helper macros
            // for pattern disambiguation). They have
            // the same dest-arg convention as the
            // bare name.
            install("fscanf_2", 2);
            install("fscanf_3", 2);
            install("fscanf_4", 2);
            install("fscanf_5", 2);
            install("sscanf_2", 2);
            install("sscanf_3", 2);
            install("sscanf_4", 2);
            install("sscanf_5", 2);
            install("scanf_2", 1);
            install("scanf_3", 1);
            install("scanf_4", 1);
            install("scanf_5", 1);
            // R460-35: readlink(path, buf, len) —
            // arg 1 is the destination buffer.
            install("readlink", 1);
            // R460-35: gethostname(name, len) —
            // arg 0 is the destination buffer.
            install("gethostname", 0);
            // R460-35: ctermid(s) — arg 0 is dest
            // buffer.
            install("ctermid", 0);
        }
        private void install(String name, int idx) {
            destArgIndex.put(name, idx);
        }
        public SourceDestConvention destArg(String name, int idx) {
            destArgIndex.put(name, idx);
            return this;
        }
        public int destArgIndexFor(String calleeName) {
            return destArgIndex.getOrDefault(calleeName, 0);
        }

        // R460-40 (2026-08-13): install a source
        // whose taint is the call's return value
        // (not a side-effect arg). The scanner
        // seeds the call target, not an arg.
        private void installReturnValue(String name) {
            returnValueSources.add(name);
        }
        public SourceDestConvention returnValueSource(String name) {
            returnValueSources.add(name);
            return this;
        }
        public boolean isReturnValueSource(String calleeName) {
            return returnValueSources.contains(calleeName);
        }
    }

    /**
     * Scan a function for taint source calls. Returns a
     * map of vars to seed as TAINTED. Each entry is
     * the destination var of a taint source call.
     */
    public static Map<TacOperand.TacVar, TaintValue> scan(
            TacFunction fn,
            Set<String> sourceFamily) {
        return scan(fn, sourceFamily,
                new SourceDestConvention());
    }

    public static Map<TacOperand.TacVar, TaintValue> scan(
            TacFunction fn,
            Set<String> sourceFamily,
            SourceDestConvention convention) {
        Map<TacOperand.TacVar, TaintValue> out = new LinkedHashMap<>();
        if (fn == null || sourceFamily == null) return out;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Call call)) continue;
                String calleeName = bareCalleeName(call);
                if (calleeName == null) continue;
                // R460-36: source family lookup with
                // normalization (mirror of R460-35b
                // sink normalization). The TAC builder
                // does not expand C preprocessor
                // macros, so calls like
                //   GETENV(ENV_VARIABLE)
                // where GETENV wraps getenv / _wgetenv
                // appear as their literal macro name.
                // Without normalization, the family
                // lookup misses every macro-wrapped
                // source call. We try:
                //   1. bare name (e.g. GETENV)
                //   2. lowercase variant (e.g. getenv)
                //   3. leading-underscore-stripped
                //      (e.g. _wgetenv -> wgetenv —
                //      useful when the family has the
                //      form without leading underscore)
                String resolvedName = null;
                if (sourceFamily.contains(calleeName)) {
                    resolvedName = calleeName;
                } else {
                    String lowered = calleeName.toLowerCase();
                    if (sourceFamily.contains(lowered)) {
                        resolvedName = lowered;
                    } else if (calleeName.startsWith("_")) {
                        String stripped = calleeName.substring(1);
                        if (sourceFamily.contains(stripped)) {
                            resolvedName = stripped;
                        }
                    }
                }
                if (resolvedName == null) continue;
                // R460-40 (2026-08-13): check
                // RETURN_VALUE convention first. For
                // sources like getenv / tmpnam the
                // taint is the call's return value
                // (e.g. `data = getenv("X")`), not
                // any side-effect arg. The scanner
                // seeds the call target; the caller's
                // Assign `data = call_target` then
                // propagates the taint to `data`.
                if (convention.isReturnValueSource(resolvedName)) {
                    TacOperand tgt = call.target();
                    if (tgt instanceof TacOperand.TacVar callTgt) {
                        out.put(callTgt, TaintValue.tainted(
                                new TaintSource(
                                        fn.name(), callTgt.name(),
                                        callTgt.version(),
                                        resolvedName, 0)));
                    }
                    continue;
                }
                // Found a taint source call. Mark the
                // destination arg as TAINTED.
                int destIdx = convention.destArgIndexFor(resolvedName);
                if (destIdx >= 0
                        && destIdx < call.arguments().size()) {
                    TacOperand arg = call.arguments().get(destIdx);
                    if (arg instanceof TacOperand.TacVar tv) {
                        out.put(tv, TaintValue.tainted(new TaintSource(
                                fn.name(), tv.name(), tv.version(),
                                resolvedName, 0)));
                    }
                }
            }
        }
        return out;
    }

    /**
     * Scan and return a list of (calleeName, destination var)
     * pairs. Useful for diagnostic reports.
     */
    public static List<SourceHit> scanWithDetails(
            TacFunction fn,
            Set<String> sourceFamily) {
        return scanWithDetails(fn, sourceFamily,
                new SourceDestConvention());
    }

    public static List<SourceHit> scanWithDetails(
            TacFunction fn,
            Set<String> sourceFamily,
            SourceDestConvention convention) {
        List<SourceHit> hits = new ArrayList<>();
        if (fn == null || sourceFamily == null) return hits;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Call call)) continue;
                String calleeName = bareCalleeName(call);
                if (calleeName == null) continue;
                if (!sourceFamily.contains(calleeName)) continue;
                // R460-40: RETURN_VALUE convention. See scan()
                // for the parallel branch.
                if (convention.isReturnValueSource(calleeName)) {
                    TacOperand tgt = call.target();
                    if (tgt instanceof TacOperand.TacVar callTgt) {
                        hits.add(new SourceHit(calleeName, callTgt, call));
                    }
                    continue;
                }
                int destIdx = convention.destArgIndexFor(calleeName);
                if (destIdx >= 0
                        && destIdx < call.arguments().size()) {
                    TacOperand arg = call.arguments().get(destIdx);
                    if (arg instanceof TacOperand.TacVar tv) {
                        hits.add(new SourceHit(calleeName, tv, call));
                    }
                }
            }
        }
        return hits;
    }

    /** Strip the _N SSA suffix from a callee name. */
    public static String bareCalleeName(TacInstruction.Call call) {
        if (call.function() instanceof TacOperand.TacVar tv) {
            String n = tv.name();
            int i = n.length() - 1;
            while (i >= 0 && Character.isDigit(n.charAt(i))) i--;
            String base = n.substring(0, i + 1);
            if (base.endsWith("_")) {
                base = base.substring(0, base.length() - 1);
            }
            return base;
        }
        return null;
    }

    public static class SourceHit {
        public final String calleeName;
        public final TacOperand.TacVar destination;
        public final TacInstruction.Call call;
        public SourceHit(String calleeName,
                         TacOperand.TacVar destination,
                         TacInstruction.Call call) {
            this.calleeName = calleeName;
            this.destination = destination;
            this.call = call;
        }
    }

    /** Convenience: get the {@code taint.sources} family
     *  from the default SinkFamilyRegistry. */
    public static Set<String> defaultSources() {
        Set<String> set = SinkFamilyRegistry.defaults()
                .family("taint.sources");
        return set == null ? new LinkedHashSet<>() : set;
    }
}
