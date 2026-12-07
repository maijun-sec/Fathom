/* R618 feature probe: C99.FUNC_NAME (c99).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
const char *feat_c99_func_name(void) {
    return __func__;
}
