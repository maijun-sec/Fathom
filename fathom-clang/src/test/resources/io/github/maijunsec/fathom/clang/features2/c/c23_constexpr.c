/* R618 feature probe: C23.CONSTEXPR (c23).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
constexpr int feat_c23_constexpr_value = 42;
int feat_c23_constexpr(void) {
    constexpr int local = 7;
    return feat_c23_constexpr_value + local;
}
