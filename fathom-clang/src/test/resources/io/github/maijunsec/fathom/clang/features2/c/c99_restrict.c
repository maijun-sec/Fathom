/* R618 feature probe: C99.RESTRICT (c99).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
void feat_c99_restrict(int *restrict a, int *restrict b, int n) {
    int i;
    for (i = 0; i < n; i++) {
        a[i] = b[i];
    }
}
