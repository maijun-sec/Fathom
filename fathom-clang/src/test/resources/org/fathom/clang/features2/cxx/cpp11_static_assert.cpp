/* R618 feature probe: CPP11.STATIC_ASSERT (cpp11).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
static_assert(sizeof(int) >= 2, "int too small");
int feat_cpp11_static_assert(void) {
    static_assert(1, "always true");
    return 1;
}
