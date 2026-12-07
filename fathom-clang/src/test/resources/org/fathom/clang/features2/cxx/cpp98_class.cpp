/* R618 feature probe: CPP98.CLASS (cpp98).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
class feat_cpp98_class {
public:
    int v;
    int get() { return v; }
};
int feat_cpp98_class_use(void) {
    feat_cpp98_class c;
    c.v = 1;
    return c.get();
}
