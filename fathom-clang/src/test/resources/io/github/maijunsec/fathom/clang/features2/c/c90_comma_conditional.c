/* R618 feature probe: C90.COMMA_CONDITIONAL (c90).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_c90_comma_conditional(int a, int b) {
    int r = (a = 1, b = 2, a + b);
    int t = a ? b : r;
    return r + t;
}
