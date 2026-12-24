/* R618 feature probe: CPP17.CONSTEXPR_IF (cpp17).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
template <int N> constexpr int feat_cpp17_constexpr_if(void) {
    if constexpr (N > 0) {
        return 1;
    } else {
        return 2;
    }
}
int feat_cpp17_constexpr_if_use(void) {
    return feat_cpp17_constexpr_if<1>();
}
