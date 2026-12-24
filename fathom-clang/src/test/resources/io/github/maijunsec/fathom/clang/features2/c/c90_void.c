/* R618 feature probe: C90.VOID (c90).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
void feat_c90_void_return(void) {
    int x = 1;
    (void)x;
    return;
}
