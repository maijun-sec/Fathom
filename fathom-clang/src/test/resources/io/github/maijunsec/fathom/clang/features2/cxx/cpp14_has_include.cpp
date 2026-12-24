/* R618 feature probe: CPP14.HAS_INCLUDE (cpp14).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
#if __has_include(<vector>)
#define FEAT_CPP14_HAS_INCLUDE 1
#else
#define FEAT_CPP14_HAS_INCLUDE 0
#endif
int feat_cpp14_has_include(void) {
    return FEAT_CPP14_HAS_INCLUDE;
}
