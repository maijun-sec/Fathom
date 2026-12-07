/* R618 feature probe: C11.CHAR_LITERAL_PREFIX (c11).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_c11_char_literal_prefix(void) {
    unsigned short b = u'b';
    unsigned int c = U'c';
    int d = L'd';
    return (int)b + (int)c + d;
}
