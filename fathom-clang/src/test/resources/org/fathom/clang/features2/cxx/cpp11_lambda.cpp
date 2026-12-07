/* R618 feature probe: CPP11.LAMBDA (cpp11).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_cpp11_lambda(int n) {
    int captured = n * 2;
    int result = 0;
    auto add = [&](int v) { result = v + captured; };
    add(1);
    return result;
}
