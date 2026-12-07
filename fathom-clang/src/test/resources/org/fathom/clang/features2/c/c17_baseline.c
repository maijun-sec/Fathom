/* R618 feature probe: C17.BASELINE (c17).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_c17_baseline(void) {
    int x = 1;
    for (int i = 0; i < 3; i++) {
        x += i;
    }
    return x;
}
