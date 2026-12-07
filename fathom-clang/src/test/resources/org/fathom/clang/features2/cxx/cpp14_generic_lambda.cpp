/* R618 feature probe: CPP14.GENERIC_LAMBDA (cpp14).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_cpp14_generic_lambda(int n) {
    auto f = [](auto x) { return x + 1; };
    auto g = [](auto x, auto y) { return x + y; };
    return f(n) + g(n, 1);
}
