/* R618 feature probe: CPP11.TEMPLATE_ALIAS (cpp11).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
#include <vector>
template <typename T> using feat_cpp11_alias = std::vector<T>;
int feat_cpp11_template_alias(void) {
    feat_cpp11_alias<int> v;
    v.push_back(1);
    return (int)v.size();
}
