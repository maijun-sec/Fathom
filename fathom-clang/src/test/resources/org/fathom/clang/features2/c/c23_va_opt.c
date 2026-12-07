/* R618 feature probe: C23.VA_OPT (c23).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
#define FEAT_C23_VA_OPT(fmt, ...) fmt __VA_OPT__(,) __VA_ARGS__
int feat_c23_va_opt(void) {
    return 1;
}
