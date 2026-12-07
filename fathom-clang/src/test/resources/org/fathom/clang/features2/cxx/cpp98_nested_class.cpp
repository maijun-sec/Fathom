/* R618 feature probe: CPP98.NESTED_CLASS (cpp98).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
class feat_cpp98_outer {
    class feat_cpp98_inner {
    public:
        int v;
    };
public:
    int make() {
        feat_cpp98_inner i;
        i.v = 1;
        return i.v;
    }
};
int feat_cpp98_nested_class(void) {
    feat_cpp98_outer o;
    return o.make();
}
