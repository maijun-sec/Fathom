/* R618 feature probe: C90.FUNCTIONS (c90).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
static int feat_c90_functions_helper(int n) {
    return n * 2;
}
int feat_c90_functions(int n) {
    int (*fp)(int) = feat_c90_functions_helper;
    return fp(n) + feat_c90_functions_helper(n + 1);
}
