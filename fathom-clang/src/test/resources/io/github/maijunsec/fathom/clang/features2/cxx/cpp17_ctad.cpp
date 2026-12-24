/* R618 feature probe: CPP17.CTAD (cpp17).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
struct feat_cpp17_ctad {
    int v;
};
int feat_cpp17_ctad_use(void) {
    feat_cpp17_ctad c{1};
    return c.v;
}
