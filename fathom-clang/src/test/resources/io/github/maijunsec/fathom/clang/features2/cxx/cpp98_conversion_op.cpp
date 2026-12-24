/* R618 feature probe: CPP98.CONVERSION_OP (cpp98).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
class feat_cpp98_conversion {
    int v;
public:
    feat_cpp98_conversion(int a) : v(a) {}
    operator int() const { return v; }
};
int feat_cpp98_conversion_op(void) {
    feat_cpp98_conversion c(3);
    int i = c;
    return i;
}
