/* R618 feature probe: C99.FLEXIBLE_ARRAY (c99).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
struct feat_c99_flex {
    int len;
    int data[];
};
int feat_c99_flexible_array(void) {
    struct feat_c99_flex *f = 0;
    return f ? f->len : 0;
}
