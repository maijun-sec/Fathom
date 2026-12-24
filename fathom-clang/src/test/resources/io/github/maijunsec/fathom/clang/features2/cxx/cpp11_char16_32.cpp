/* R618 feature probe: CPP11.CHAR16_32 (cpp11).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_cpp11_char16_32(void) {
    char16_t a = u'a';
    char32_t b = U'b';
    return (int)a + (int)b;
}
