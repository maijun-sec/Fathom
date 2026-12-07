/* R618 feature probe: CPP20.CONCEPT (cpp20).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
#include <concepts>
template <typename T>
concept feat_cpp20_addable = requires(T a, T b) { a + b; };
template <feat_cpp20_addable T> T feat_cpp20_concept(T a, T b) {
    return a + b;
}
int feat_cpp20_concept_use(void) {
    return feat_cpp20_concept(1, 2);
}
