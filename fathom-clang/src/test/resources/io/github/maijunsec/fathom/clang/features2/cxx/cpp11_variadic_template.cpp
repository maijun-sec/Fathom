/* R618 feature probe: CPP11.VARIADIC_TEMPLATE (cpp11).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
template <typename... Args> int feat_cpp11_variadic(Args... args) {
    return sizeof...(args);
}
int feat_cpp11_variadic_template(void) {
    return feat_cpp11_variadic(1, 2, 3);
}
