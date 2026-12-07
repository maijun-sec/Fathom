/* R618 feature probe: CPP98.CASTS (cpp98).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
class feat_cpp98_polymorphic {
public:
    virtual ~feat_cpp98_polymorphic() {}
    virtual int id() { return 1; }
};
int feat_cpp98_casts(double d, void *v, feat_cpp98_polymorphic *p) {
    int a = static_cast<int>(d);
    int b = reinterpret_cast<int>(v);
    const int *cp = &a;
    int *q = const_cast<int *>(cp);
    feat_cpp98_polymorphic *r = dynamic_cast<feat_cpp98_polymorphic *>(p);
    return a + b + *q + (r == 0 ? 0 : r->id());
}
