/* R618 feature probe: CPP11.CONSTEXPR (cpp11).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
constexpr int feat_cpp11_constexpr_value = 42;
constexpr int feat_cpp11_constexpr_fn(int x) { return x * 2; }
int feat_cpp11_constexpr(void) {
    return feat_cpp11_constexpr_value + feat_cpp11_constexpr_fn(2);
}
