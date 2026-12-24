/* R618 feature probe: C99.LONG_LONG (c99).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
long long feat_c99_long_long(void) {
    long long x = 1LL;
    unsigned long long y = 2ULL;
    return (int)(x + (long long)y);
}
