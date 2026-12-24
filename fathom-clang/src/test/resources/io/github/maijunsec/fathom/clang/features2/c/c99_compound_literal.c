/* R618 feature probe: C99.COMPOUND_LITERAL (c99).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_c99_compound_literal(void) {
    int *p = (int[]){1, 2, 3};
    return p[0] + p[2];
}
