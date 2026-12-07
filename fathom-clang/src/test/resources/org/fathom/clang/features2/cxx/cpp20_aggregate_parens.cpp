/* R618 feature probe: CPP20.AGGREGATE_PARENS (cpp20).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
struct feat_cpp20_agg {
    int a;
    int b;
};
int feat_cpp20_aggregate_parens(void) {
    feat_cpp20_agg g(1, 2);
    return g.a + g.b;
}
