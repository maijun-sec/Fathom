/* R618 feature probe: CPP98.CONST_MUTABLE (cpp98).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
class feat_cpp98_const_mutable {
public:
    const int fixed;
    mutable int cached;
    feat_cpp98_const_mutable() : fixed(1), cached(0) {}
    int get() const { return fixed; }
    void bump() { cached++; }
};
int feat_cpp98_const_mutable_use(void) {
    feat_cpp98_const_mutable c;
    c.bump();
    return c.get();
}
