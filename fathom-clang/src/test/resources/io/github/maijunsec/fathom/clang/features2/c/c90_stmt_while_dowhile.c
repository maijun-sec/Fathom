/* R618 feature probe: C90.STMT_WHILE_DOWHILE (c90).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_c90_stmt_while_dowhile(int n) {
    int i = 0;
    int r = 0;
    while (i < n) {
        r += i;
        i++;
    }
    do {
        r++;
        i--;
    } while (i > 0);
    return r;
}
