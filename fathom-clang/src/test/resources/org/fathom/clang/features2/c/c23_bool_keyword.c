/* R618 feature probe: C23.BOOL_KEYWORD (c23).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_c23_bool_keyword(void) {
    bool b = true;
    if (b) {
        return 1;
    }
    return 0;
}
