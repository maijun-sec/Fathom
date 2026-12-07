/* R618 feature probe: C99.VARIADIC_MACRO (c99).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
#define FEAT_C99_VMAC(fmt, ...) feat_c99_vmac_impl(fmt, __VA_ARGS__)
static int feat_c99_vmac_impl(int a, int b) { return a + b; }
int feat_c99_variadic_macro(void) {
    return FEAT_C99_VMAC(1, 2);
}
