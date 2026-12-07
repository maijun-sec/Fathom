/* R618 feature probe: C11.STATIC_ASSERT (c11).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
_Static_assert(sizeof(int) >= 2, "int too small");
int feat_c11_static_assert(void) {
    _Static_assert(1, "always true");
    return 1;
}
