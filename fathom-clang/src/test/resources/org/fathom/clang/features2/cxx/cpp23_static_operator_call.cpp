/* R618 feature probe: CPP23.STATIC_OPERATOR_CALL (cpp23).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
struct feat_cpp23_static_operator {
    int v;
    static int operator()(int x) { return x + 1; }
};
int feat_cpp23_static_operator_call(void) {
    return feat_cpp23_static_operator{0}(1);
}
