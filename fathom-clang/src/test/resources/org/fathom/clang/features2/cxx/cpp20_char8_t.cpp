/* R618 feature probe: CPP20.CHAR8_T (cpp20).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
#include <cuchar>
int feat_cpp20_char8_t(void) {
    char8_t c = u8'a';
    return (int)c;
}
