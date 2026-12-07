/* R618 feature probe: CPP20.REQUIRES_EXPR (cpp20).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
template <typename T> int feat_cpp20_requires_expr(T a) {
    if constexpr (requires { a + a; }) {
        return 1;
    }
    return 0;
}
int feat_cpp20_requires_expr_use(void) {
    return feat_cpp20_requires_expr(1);
}
