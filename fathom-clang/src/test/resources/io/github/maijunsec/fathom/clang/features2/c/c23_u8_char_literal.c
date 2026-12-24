/* R618 feature probe: C23.U8_CHAR_LITERAL (c23).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_c23_u8_char_literal(void) {
    unsigned char a = u8'a';
    return (int)a;
}
