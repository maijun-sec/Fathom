/* R618 feature probe: CPP23.DEDUCING_THIS (cpp23).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
struct feat_cpp23_deducing_this {
    int v;
    int get(this auto &self) { return self.v; }
};
int feat_cpp23_deducing_this_use(void) {
    feat_cpp23_deducing_this o{1};
    return o.get();
}
