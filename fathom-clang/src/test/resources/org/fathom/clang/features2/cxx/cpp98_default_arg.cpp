/* R618 feature probe: CPP98.DEFAULT_ARG (cpp98).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_cpp98_default_arg(int a, int b = 2) {
    return a + b;
}
int feat_cpp98_default_arg(void) {
    return feat_cpp98_default_arg(1) + feat_cpp98_default_arg(1, 3);
}
