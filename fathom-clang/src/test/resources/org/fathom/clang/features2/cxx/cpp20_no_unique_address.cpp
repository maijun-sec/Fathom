/* R618 feature probe: CPP20.NO_UNIQUE_ADDRESS (cpp20).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
struct feat_cpp20_no_unique_address {
    [[no_unique_address]] int empty;
    int v;
};
int feat_cpp20_no_unique_address_use(void) {
    feat_cpp20_no_unique_address s;
    s.v = 1;
    return s.v;
}
