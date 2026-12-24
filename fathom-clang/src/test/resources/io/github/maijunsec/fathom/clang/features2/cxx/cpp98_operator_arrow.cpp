/* R618 feature probe: CPP98.OPERATOR_ARROW (cpp98).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
struct feat_cpp98_arrow_target { int v; };
class feat_cpp98_arrow {
public:
    feat_cpp98_arrow_target target;
    feat_cpp98_arrow_target *operator->() { return &target; }
};
int feat_cpp98_operator_arrow(void) {
    feat_cpp98_arrow a;
    a->v = 2;
    return a->v;
}
