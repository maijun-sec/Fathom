/* R618 feature probe: C90.PREPROCESSOR (c90).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
#define FEAT_C90_MACRO 3
#define FEAT_C90_FN(x) ((x) + FEAT_C90_MACRO)
#if defined(FEAT_C90_MACRO) && FEAT_C90_MACRO > 1
#define FEAT_C90_BRANCH 1
#else
#define FEAT_C90_BRANCH 0
#endif
int feat_c90_preprocessor(void) {
    return FEAT_C90_FN(1) + FEAT_C90_BRANCH;
}
