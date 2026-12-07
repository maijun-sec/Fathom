/* R618 feature probe: C99.VLA (c99).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_c99_vla(int n) {
    int buf[n];
    int i;
    for (i = 0; i < n; i++) {
        buf[i] = i;
    }
    return buf[0];
}
