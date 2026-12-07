/* R618 feature probe: CPP23.IF_CONSTEVAL (cpp23).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
consteval bool feat_cpp23_is_one(int x) { return x == 1; }
int feat_cpp23_if_consteval(int x) {
    if consteval { feat_cpp23_is_one(x) } {
        return 1;
    }
    return 0;
}
