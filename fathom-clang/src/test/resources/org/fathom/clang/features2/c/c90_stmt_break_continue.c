/* R618 feature probe: C90.STMT_BREAK_CONTINUE (c90).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_c90_stmt_break_continue(int n) {
    int r = 0;
    int i;
    for (i = 0; i < n; i++) {
        if (i == 2)
            continue;
        if (i == 5)
            break;
        r += i;
    }
    return r;
}
