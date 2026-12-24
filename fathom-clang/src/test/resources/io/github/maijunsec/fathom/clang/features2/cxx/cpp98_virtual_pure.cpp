/* R618 feature probe: CPP98.VIRTUAL_PURE (cpp98).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
class feat_cpp98_base {
public:
    virtual int value() { return 1; }
    virtual ~feat_cpp98_base() {}
};
class feat_cpp98_derived : public feat_cpp98_base {
public:
    virtual int value() { return 2; }
};
int feat_cpp98_virtual_pure(void) {
    feat_cpp98_base *p = new feat_cpp98_derived();
    int r = p->value();
    delete p;
    return r;
}
