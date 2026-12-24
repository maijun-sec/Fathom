/* R618 feature probe: CPP98.CTOR_DTOR (cpp98).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
class feat_cpp98_ctor_dtor {
public:
    int v;
    feat_cpp98_ctor_dtor() { v = 0; }
    feat_cpp98_ctor_dtor(int a) { v = a; }
    ~feat_cpp98_ctor_dtor() { v = 0; }
};
int feat_cpp98_ctor_dtor_use(void) {
    feat_cpp98_ctor_dtor a;
    feat_cpp98_ctor_dtor b(3);
    return a.v + b.v;
}
