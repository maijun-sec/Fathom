/* R618 feature probe: C23.STATIC_COMPOUND_LITERAL (c23).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_c23_static_compound_literal(void) {
    static int *p = (static int[]){1, 2, 3};
    return p[0];
}
