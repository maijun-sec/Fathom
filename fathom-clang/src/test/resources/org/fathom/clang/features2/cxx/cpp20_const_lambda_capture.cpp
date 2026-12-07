/* R618 feature probe: CPP20.CONST_LAMBDA_CAPTURE (cpp20).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_cpp20_const_lambda_capture(int n) {
    const int captured = n;
    auto f = [captured]() { return captured + 1; };
    return f();
}
