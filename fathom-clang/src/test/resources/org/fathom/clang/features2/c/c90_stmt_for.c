/* R618 feature probe: C90.STMT_FOR (c90).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_c90_stmt_for(int n) {
    int r = 0;
    int i;
    for (i = 0; i < n; i++) {
        r += i;
    }
    return r;
}
