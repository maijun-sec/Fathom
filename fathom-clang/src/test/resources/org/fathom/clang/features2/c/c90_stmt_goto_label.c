/* R618 feature probe: C90.STMT_GOTO_LABEL (c90).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_c90_stmt_goto_label(int a) {
    int r = 0;
    if (a > 0)
        goto feat_c90_skip;
    r = 1;
feat_c90_skip:
    r += 2;
    return r;
}
