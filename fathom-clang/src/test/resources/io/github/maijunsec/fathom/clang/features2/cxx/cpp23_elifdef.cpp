/* R618 feature probe: CPP23.ELIFDEF (cpp23).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
#ifdef FEAT_CPP23_ELIFDEF_A
#define FEAT_CPP23_ELIFDEF_R 1
#elifdef FEAT_CPP23_ELIFDEF_B
#define FEAT_CPP23_ELIFDEF_R 2
#else
#define FEAT_CPP23_ELIFDEF_R 3
#endif
int feat_cpp23_elifdef(void) {
    return FEAT_CPP23_ELIFDEF_R;
}
