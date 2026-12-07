/* R618 feature probe: C90.SIZEOF_CAST (c90).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_c90_sizeof_cast(void) {
    int x = 1;
    size_t s = sizeof(x);
    double d = (double)x;
    long l = (long)d;
    return (int)(s + d + l);
}
