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
package io.github.maijunsec.fathom.dfa.checkers.crypto;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

import io.github.maijunsec.fathom.dfa.analyze.FactKind;
import io.github.maijunsec.fathom.dfa.analyze.DfaChecker;
import io.github.maijunsec.fathom.dfa.analyze.DfaFunctionState;
import io.github.maijunsec.fathom.dfa.analyze.DfaState;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.dfa.analyze.SinkFamilyRegistry;
import io.github.maijunsec.fathom.reporter.format.Severity;

/**
 * CWE-327 / CWE-328 / CWE-338: weak / broken crypto, weak PRNG.
 * Pure name match against the {@code weak-crypto.functions} and
 * {@code weak-prng.functions} sink families.
 */
public final class WeakCryptoChecker extends DfaChecker {

    private final FactKind cryptoKind =
            FactKind.builder("WeakCrypto")
                    .with(FactKind.Trait.IS_PATH_SINK)
                    .build();

    public WeakCryptoChecker() {
        declareKinds(cryptoKind);
    }

    @Override public String id() { return "WeakCrypto"; }
    @Override public String description() {
        return "CWE-327 / CWE-328 / CWE-338: weak / broken crypto or PRNG";
    }
    @Override public Finding.Severity defaultSeverity() { return Finding.Severity.MEDIUM; }

    @Override public Set<FactKind> readKinds() { return Set.of(cryptoKind); }

    @Override
    public void initFunction(DfaFunctionState fs) {
        TacFunction fn = fs.function();
        Set<String> weakCrypto = SinkFamilyRegistry.defaults().family("weak-crypto.functions");
        Set<String> weakPrng = SinkFamilyRegistry.defaults().family("weak-prng.functions");
        Map<String, TacInstruction> map = new LinkedHashMap<>();
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Call c)) continue;
                String name = calleeName(c.function());
                if (name == null) continue;
                if (matchesAny(weakCrypto, name) || matchesAny(weakPrng, name)) {
                    map.put(name, c);
                } else if (isCryptoApiCall(name) && c.arguments().size() >= 2) {
                    // Win32 CALG_<weak> detection (CWE-327/328).
                    String alg = calgName(c.arguments().get(1));
                    if (alg != null && isWeakCalg(alg)) {
                        map.put(name + "[" + alg + "]", c);
                    }
                }
            }
        }
        // Report now, because WeakCryptoChecker has no "all-function
        // store" mode; it only buffers into a static accumulator.
        // Better: per-function storage in a member field.
        // (Redeclared below as a per-function map.)
        // Use the inline report path to avoid a static field.
        // (Falls through to checkFunction.)
        firstCallByFunction.put(fn, map);
    }

    @Override
    public void initState(DfaState s) {
        TacInstruction ins = s.instruction();
        if (ins instanceof TacInstruction.Call c) {
            String name = calleeName(c.function());
            Set<String> weakCrypto = SinkFamilyRegistry.defaults().family("weak-crypto.functions");
            Set<String> weakPrng = SinkFamilyRegistry.defaults().family("weak-prng.functions");
            if (name != null && (matchesAny(weakCrypto, name) || matchesAny(weakPrng, name))) {
                s.annotate(cryptoKind);
            }
            // Win32 CryptoAPI: detect weak algorithm constants
            // (CALG_DES, CALG_3DES, CALG_RC4, CALG_MD2/MD4/MD5,
            // CALG_SHA1, ...) passed to CryptCreateHash (2nd arg)
            // or CryptDeriveKey (2nd arg). The C source uses
            // `#define CALG_3DES 0x6603` so the TAC carries an
            // integer; we map the integer back to a CALG name
            // via {@link #calgName}. Some Juliet variants also
            // pass the constant as a String literal via a macro
            // that the pre-processor left in place, so we check
            // both encodings.
            if (name != null && isCryptoApiCall(name)) {
                List<TacOperand> args = c.arguments();
                if (args.size() >= 2) {
                    String alg = calgName(args.get(1));
                    if (alg != null && isWeakCalg(alg)) {
                        s.annotate(cryptoKind);
                    }
                }
            }
        }
    }

    private static final java.util.Set<String> WEAK_CALG = java.util.Set.of(
            "CALG_DES", "CALG_3DES", "CALG_DESX",
            "CALG_RC2", "CALG_RC4", "CALG_RC5",
            "CALG_MD2", "CALG_MD4", "CALG_MD5",
            "CALG_SHA1", "CALG_SSL3_SHAMD5");

    private static final java.util.Set<String> STRONG_CALG = java.util.Set.of(
            "CALG_AES_128", "CALG_AES_192", "CALG_AES_256",
            "CALG_SHA_256", "CALG_SHA_384", "CALG_SHA_512");

    private static boolean isWeakCalg(String alg) {
        return WEAK_CALG.contains(alg);
    }

    private static final java.util.Set<String> CRYPTO_API_FNS = java.util.Set.of(
            "CryptCreateHash", "CryptDeriveKey",
            "CryptEncrypt", "CryptDecrypt",
            "CryptHashData", "CryptHashSessionKey",
            "CryptSignHash", "CryptVerifySignature");

    private static boolean isCryptoApiCall(String name) {
        return CRYPTO_API_FNS.contains(name);
    }

    /**
     * Map a TAC operand to a CALG_* name. Three encodings are
     * possible in Juliet sources:
     * <ul>
     *   <li>{@code CALG_3DES} is a {@code #define} of an int
     *       constant ({@code 0x6603}); if the preprocessor
     *       runs, the TAC carries the int literal and we map
     *       the value back to the symbol name via the
     *       Microsoft public table.</li>
     *   <li>If the preprocessor does NOT run, the source
     *       identifier {@code CALG_3DES} reaches the TAC
     *       builder as a {@link TacOperand.TacVar} whose
     *       {@code name()} is {@code CALG_3DES} (with an SSA
     *       version suffix). Match by name.</li>
     *   <li>Some pre-processed variants pass the symbol as a
     *       string literal (preserved by the TAC builder's
     *       raw-signature pass-through); we accept that form
     *       directly.</li>
     * </ul>
     */
    private static String calgName(TacOperand op) {
        if (op instanceof TacOperand.TacConst c) {
            Object v = c.value();
            if (v instanceof String s && s.startsWith("CALG_")) return s;
            if (v instanceof Number n) {
                return calgFromInt(n.longValue());
            }
        }
        if (op instanceof TacOperand.TacVar tv) {
            String name = tv.name();
            // Strip the trailing _NN SSA version if present.
            int idx = name.lastIndexOf('_');
            if (idx > 0 && idx < name.length() - 1
                    && name.substring(idx + 1).chars().allMatch(Character::isDigit)) {
                name = name.substring(0, idx);
            }
            if (name.startsWith("CALG_")) return name;
        }
        return null;
    }

    private static String calgFromInt(long v) {
        if (v == 0x6601L) return "CALG_DES";
        if (v == 0x6603L) return "CALG_3DES";
        if (v == 0x6604L) return "CALG_DESX";
        if (v == 0x6602L) return "CALG_RC2";
        if (v == 0x6801L) return "CALG_RC4";
        if (v == 0x6802L) return "CALG_RC5";
        if (v == 0x8001L) return "CALG_MD2";
        if (v == 0x8002L) return "CALG_MD4";
        if (v == 0x8003L) return "CALG_MD5";
        if (v == 0x8004L) return "CALG_SHA1";
        if (v == 0x800CL) return "CALG_SSL3_SHAMD5";
        if (v == 0x660EL) return "CALG_AES_128";
        if (v == 0x660FL) return "CALG_AES_192";
        if (v == 0x6610L) return "CALG_AES_256";
        if (v == 0x800CL) return "CALG_SHA_256";
        if (v == 0x800DL) return "CALG_SHA_384";
        if (v == 0x800EL) return "CALG_SHA_512";
        return null;
    }

    @Override
    public void checkFunction(DfaFunctionState fs, FindingReporter reporter) {
        TacFunction fn = fs.function();
        Map<String, TacInstruction> map = firstCallByFunction.get(fn);
        if (map == null) return;
        for (Map.Entry<String, TacInstruction> e : map.entrySet()) {
            reporter.report(new Finding(
                    Finding.Kind.SUSPICIOUS_PATH,
                    defaultSeverity(),
                    "Use of weak crypto / PRNG: " + e.getKey(),
                    fn, e.getValue(), null, null));
        }
    }

    /** Per-function first-call map; reset on every initFunction. */
    private final Map<TacFunction, Map<String, TacInstruction>> firstCallByFunction = new LinkedHashMap<>();

    private static boolean matchesAny(Set<String> family, String name) {
        if (name == null) return false;
        for (String f : family) {
            if (name.equals(f) || name.startsWith(f + "_")) return true;
        }
        return false;
    }

    private static String calleeName(TacOperand calleeOp) {
        if (calleeOp instanceof TacOperand.TacConst cn
                && cn.value() instanceof String s) return s;
        if (calleeOp instanceof TacOperand.TacVar tv) {
            int idx = tv.name().lastIndexOf('_');
            if (idx > 0) {
                String tail = tv.name().substring(idx + 1);
                if (!tail.isEmpty() && tail.chars().allMatch(Character::isDigit)) {
                    return tv.name().substring(0, idx);
                }
            }
            return tv.name();
        }
        return null;
    }
}
