/* R618 feature probe: CPP98.THIS (cpp98).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
class feat_cpp98_this {
public:
    int v;
    feat_cpp98_this *self() { return this; }
};
int feat_cpp98_this_use(void) {
    feat_cpp98_this c;
    c.v = 1;
    return c.self()->v;
}
