/* R618 feature probe: C23.ELIFDEF (c23).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
#define FEAT_C23_ELIFDEF_A 1
#ifdef FEAT_C23_ELIFDEF_A
#define FEAT_C23_ELIFDEF_R 1
#elifdef FEAT_C23_ELIFDEF_B
#define FEAT_C23_ELIFDEF_R 2
#else
#define FEAT_C23_ELIFDEF_R 3
#endif
int feat_c23_elifdef(void) {
    return FEAT_C23_ELIFDEF_R;
}
