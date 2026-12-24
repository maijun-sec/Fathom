/* R618 feature probe: C23.STATIC_ASSERT_KEYWORD (c23).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
static_assert(sizeof(int) >= 2);
int feat_c23_static_assert_keyword(void) {
    static_assert(1);
    return 1;
}
