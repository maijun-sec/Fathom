/* R618 feature probe: CPP11.DELEGATING_CTOR (cpp11).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
class feat_cpp11_delegating {
public:
    int a;
    int b;
    feat_cpp11_delegating() : a(0), b(0) {}
    feat_cpp11_delegating(int x) : feat_cpp11_delegating() { a = x; }
};
int feat_cpp11_delegating_ctor(void) {
    feat_cpp11_delegating c(3);
    return c.a + c.b;
}
