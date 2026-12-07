/* R618 feature probe: CPP20.TEMPLATED_LAMBDA (cpp20).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
template <typename T> int feat_cpp20_templated_lambda(T a) {
    auto f = []<typename U>(U x) { return x + 1; };
    return f(a);
}
int feat_cpp20_templated_lambda_use(void) {
    return feat_cpp20_templated_lambda(1);
}
