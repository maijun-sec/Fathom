/* R618 feature probe: C23.AUTO_TYPE (c23).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_c23_auto_type(void) {
    auto x = 5;
    auto y = x + 1;
    return y;
}
