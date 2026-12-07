/* R618 feature probe: CPP98.NAMESPACE (cpp98).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
namespace feat_cpp98_ns {
int helper(int x) { return x + 1; }
struct box { int v; };
}
int feat_cpp98_namespace(void) {
    feat_cpp98_ns::box b;
    b.v = 1;
    return feat_cpp98_ns::helper(b.v);
}
