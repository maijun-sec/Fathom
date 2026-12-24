/* R618 feature probe: CPP14.LAMBDA_INIT_CAPTURE (cpp14).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_cpp14_lambda_init_capture(int n) {
    int total = 0;
    auto f = [total = n * 2]() mutable { total += 1; return total; };
    return f();
}
