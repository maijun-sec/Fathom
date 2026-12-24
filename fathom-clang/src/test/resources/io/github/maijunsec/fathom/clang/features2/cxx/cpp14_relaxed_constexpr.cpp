/* R618 feature probe: CPP14.RELAXED_CONSTEXPR (cpp14).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
constexpr int feat_cpp14_relaxed(int n) {
    int r = 0;
    for (int i = 0; i < n; i++) {
        r += i;
    }
    return r;
}
int feat_cpp14_relaxed_constexpr(void) {
    return feat_cpp14_relaxed(3);
}
