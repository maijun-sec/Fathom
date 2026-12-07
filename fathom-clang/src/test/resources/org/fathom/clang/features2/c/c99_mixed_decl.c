/* R618 feature probe: C99.MIXED_DECL (c99).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_c99_mixed_decl(void) {
    int a = 1;
    a = a + 1;
    int b = 2;
    return a + b;
}
