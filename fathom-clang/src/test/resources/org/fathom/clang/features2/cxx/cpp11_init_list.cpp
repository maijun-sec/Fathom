/* R618 feature probe: CPP11.INIT_LIST (cpp11).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
#include <initializer_list>
int feat_cpp11_sum(std::initializer_list<int> l) {
    int s = 0;
    for (int v : l) {
        s += v;
    }
    return s;
}
int feat_cpp11_init_list(void) {
    return feat_cpp11_sum({1, 2, 3});
}
