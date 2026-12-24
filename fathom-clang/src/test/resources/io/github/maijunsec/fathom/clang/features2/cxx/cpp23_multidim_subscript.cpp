/* R618 feature probe: CPP23.MULTIDIM_SUBSCRIPT (cpp23).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
struct feat_cpp23_multidim {
    int v;
    int operator[](int i, int j) const { return v + i + j; }
};
int feat_cpp23_multidim_subscript(void) {
    feat_cpp23_multidim m{1};
    return m[1, 2];
}
