/* R618 feature probe: CPP20.CONSTRAINED_TEMPLATE (cpp20).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
template <typename T>
concept feat_cpp20_addable = requires(T a, T b) { a + b; };
template <feat_cpp20_addable T> T feat_cpp20_constrained(T a) {
    return a + a;
}
int feat_cpp20_constrained_template(void) {
    return feat_cpp20_constrained(1);
}
