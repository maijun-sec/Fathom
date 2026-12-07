/* R618 feature probe: CPP17.NESTED_NAMESPACE (cpp17).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
namespace feat_cpp17_outer {
namespace inner {
int helper(int x) { return x + 1; }
}
}
int feat_cpp17_nested_namespace(void) {
    return feat_cpp17_outer::inner::helper(1);
}
