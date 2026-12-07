/* R618 feature probe: CPP11.NOEXCEPT (cpp11).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_cpp11_noexcept(int x) noexcept {
    return x;
}
int feat_cpp11_noexcept_operator(int x) {
    return noexcept(x) ? 1 : 0;
}
