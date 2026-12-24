/* R618 feature probe: CPP98.TYPENAME (cpp98).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
#include <vector>
template <typename T> void feat_cpp98_typename(std::vector<T> &v) {
    typename std::vector<T>::iterator it = v.begin();
    (void)it;
}
int feat_cpp98_typename(void) {
    std::vector<int> v;
    feat_cpp98_typename(v);
    return 0;
}
