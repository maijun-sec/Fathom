/* R618 feature probe: C99.INLINE (c99).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
inline int feat_c99_inline(int a) {
    return a + 1;
}
int feat_c99_inline_user(int a) {
    return feat_c99_inline(a);
}
