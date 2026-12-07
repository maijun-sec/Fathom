/* R618 feature probe: C23.ELIFNDEF (c23).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
#ifdef FEAT_C23_ELIFNDEF_MISSING
#define FEAT_C23_ELIFNDEF_R 1
#elifndef FEAT_C23_ELIFNDEF_MISSING
#define FEAT_C23_ELIFNDEF_R 2
#else
#define FEAT_C23_ELIFNDEF_R 3
#endif
int feat_c23_elifndef(void) {
    return FEAT_C23_ELIFNDEF_R;
}
