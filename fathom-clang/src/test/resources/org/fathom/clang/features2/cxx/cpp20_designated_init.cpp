/* R618 feature probe: CPP20.DESIGNATED_INIT (cpp20).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
struct feat_cpp20_desig {
    int a;
    int b;
};
int feat_cpp20_designated_init(void) {
    feat_cpp20_desig d{.a = 1, .b = 2};
    return d.a + d.b;
}
