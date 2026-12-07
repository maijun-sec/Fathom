/* R618 feature probe: C90.ARRAYS (c90).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_c90_arrays(void) {
    int one[4];
    int two[2][3];
    one[0] = 1;
    two[1][2] = 5;
    return one[0] + two[1][2];
}
