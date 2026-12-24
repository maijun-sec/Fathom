/* R618 feature probe: CPP11.USING_ALIAS (cpp11).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
using feat_cpp11_int = int;
int feat_cpp11_using_alias(void) {
    feat_cpp11_int x = 3;
    return x;
}
