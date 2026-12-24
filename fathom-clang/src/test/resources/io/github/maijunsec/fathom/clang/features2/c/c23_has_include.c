/* R618 feature probe: C23.HAS_INCLUDE (c23).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
#if __has_include(<stddef.h>)
#define FEAT_C23_HAS_INCLUDE 1
#else
#define FEAT_C23_HAS_INCLUDE 0
#endif
int feat_c23_has_include(void) {
    return FEAT_C23_HAS_INCLUDE;
}
