/* R618 feature probe: C90.STMT_RETURN_NULL (c90).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_c90_stmt_return_null(int a) {
    if (a > 0) {
        return 1;
    }
    return 0;
}
