/* R618 feature probe: CPP98.STATIC_MEMBER (cpp98).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
class feat_cpp98_static_member {
public:
    static int total;
    static int get() { return total; }
};
int feat_cpp98_static_member::total = 0;
int feat_cpp98_static_member_use(void) {
    feat_cpp98_static_member::total = 3;
    return feat_cpp98_static_member::get();
}
