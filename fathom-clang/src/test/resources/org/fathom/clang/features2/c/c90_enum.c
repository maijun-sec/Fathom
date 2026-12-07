/* R618 feature probe: C90.ENUM (c90).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
enum feat_c90_enum { FEAT_C90_A, FEAT_C90_B = 5, FEAT_C90_C };
int feat_c90_enum(void) {
    enum feat_c90_enum e = FEAT_C90_B;
    return (int)e + FEAT_C90_C;
}
