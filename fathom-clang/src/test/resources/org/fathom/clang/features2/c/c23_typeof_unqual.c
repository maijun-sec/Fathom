/* R618 feature probe: C23.TYPEOF_UNQUAL (c23).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_c23_typeof_unqual(void) {
    const int x = 5;
    typeof_unqual(x) y = 6;
    return y;
}
