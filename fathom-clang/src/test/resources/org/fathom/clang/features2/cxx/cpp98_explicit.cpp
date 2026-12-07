/* R618 feature probe: CPP98.EXPLICIT (cpp98).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
class feat_cpp98_explicit {
    int v;
public:
    explicit feat_cpp98_explicit(int a) : v(a) {}
    int get() const { return v; }
};
int feat_cpp98_explicit_use(void) {
    feat_cpp98_explicit e(4);
    return e.get();
}
