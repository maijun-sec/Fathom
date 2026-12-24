/* R618 feature probe: CPP98.INLINE (cpp98).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
inline int feat_cpp98_inline(int a) {
    return a + 1;
}
int feat_cpp98_inline(void) {
    return feat_cpp98_inline(1);
}
