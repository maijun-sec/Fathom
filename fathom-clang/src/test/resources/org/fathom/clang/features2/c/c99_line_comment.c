/* R618 feature probe: C99.LINE_COMMENT (c99).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
// a line comment
int feat_c99_line_comment(void) {
    int x = 1; // trailing comment
    return x;
}
