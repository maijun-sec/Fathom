/* R618 feature probe: CPP11.INHERITED_CTOR (cpp11).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
class feat_cpp11_inherited_base {
public:
    int v;
    feat_cpp11_inherited_base(int a) : v(a) {}
};
class feat_cpp11_inherited : public feat_cpp11_inherited_base {
public:
    using feat_cpp11_inherited_base::feat_cpp11_inherited_base;
};
int feat_cpp11_inherited_ctor(void) {
    feat_cpp11_inherited c(5);
    return c.v;
}
