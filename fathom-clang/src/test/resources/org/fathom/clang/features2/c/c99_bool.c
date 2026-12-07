/* R618 feature probe: C99.BOOL (c99).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_c99_bool(int a) {
    _Bool b = a > 0;
    if (b) {
        return 1;
    }
    return 0;
}
