/* R618 feature probe: CPP11.LAMBDA_CAPTURE_ALL (cpp11).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_cpp11_lambda_capture_all(int n) {
    int local = n;
    int total = 0;
    auto f = [=]() mutable { total += local; };
    f();
    auto g = [&]() { total += local; };
    g();
    return total;
}
