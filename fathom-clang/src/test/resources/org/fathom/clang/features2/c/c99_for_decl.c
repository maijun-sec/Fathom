/* R618 feature probe: C99.FOR_DECL (c99).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_c99_for_decl(int n) {
    int r = 0;
    for (int i = 0; i < n; i++) {
        r += i;
    }
    return r;
}
