/* R618 feature probe: CPP17.STATIC_ASSERT_NO_MSG (cpp17).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
static_assert(sizeof(int) >= 2);
int feat_cpp17_static_assert_no_msg(void) {
    static_assert(1);
    return 1;
}
