/* R618 feature probe: CPP98.TYPEID (cpp98).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
#include <typeinfo>
int feat_cpp98_typeid(int x) {
    const std::type_info &t = typeid(x);
    return (int)t.hash_code();
}
