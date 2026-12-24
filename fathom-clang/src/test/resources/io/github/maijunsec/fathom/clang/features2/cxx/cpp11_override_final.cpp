/* R618 feature probe: CPP11.OVERRIDE_FINAL (cpp11).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
class feat_cpp11_base {
public:
    virtual int value() { return 1; }
    virtual ~feat_cpp11_base() {}
};
class feat_cpp11_derived : public feat_cpp11_base {
public:
    int value() override { return 2; }
};
class feat_cpp11_final : public feat_cpp11_derived {
public:
    int value() final { return 3; }
};
int feat_cpp11_override_final(void) {
    feat_cpp11_base *p = new feat_cpp11_final();
    int r = p->value();
    delete p;
    return r;
}
