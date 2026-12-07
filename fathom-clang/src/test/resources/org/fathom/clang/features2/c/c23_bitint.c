/* R618 feature probe: C23.BITINT (c23).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_c23_bitint(void) {
    _BitInt(32) a = 5;
    unsigned _BitInt(16) b = 3;
    return (int)(a + b);
}
