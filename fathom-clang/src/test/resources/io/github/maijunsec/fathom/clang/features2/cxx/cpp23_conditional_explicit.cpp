/* R618 feature probe: CPP23.CONDITIONAL_EXPLICIT (cpp23).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
class feat_cpp23_conditional_explicit {
    int v;
public:
    explicit(true) feat_cpp23_conditional_explicit(int a) : v(a) {}
    int get() const { return v; }
};
int feat_cpp23_conditional_explicit_use(void) {
    feat_cpp23_conditional_explicit e(4);
    return e.get();
}
