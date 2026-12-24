/* R618 feature probe: C23.ALIGNOF_KEYWORD (c23).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_c23_alignof_keyword(void) {
    int a = alignof(int);
    int b = alignof(double);
    return a + (int)b;
}
