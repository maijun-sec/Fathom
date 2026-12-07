/* R618 feature probe: CPP98.CTOR_INIT_LIST (cpp98).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
class feat_cpp98_ctor_init {
public:
    int a;
    int b;
    feat_cpp98_ctor_init(int x, int y) : a(x), b(y) {}
};
int feat_cpp98_ctor_init_list(void) {
    feat_cpp98_ctor_init c(1, 2);
    return c.a + c.b;
}
