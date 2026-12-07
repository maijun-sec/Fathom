/* R618 feature probe: C23.ENUM_FIXED_TYPE (c23).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
enum feat_c23_enum_fixed : unsigned char {
    FEAT_C23_ENUM_A = 1,
    FEAT_C23_ENUM_B = 2
};
int feat_c23_enum_fixed_type(void) {
    enum feat_c23_enum_fixed e = FEAT_C23_ENUM_B;
    return (int)e;
}
