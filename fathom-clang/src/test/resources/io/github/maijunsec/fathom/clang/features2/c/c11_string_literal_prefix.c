/* R618 feature probe: C11.STRING_LITERAL_PREFIX (c11).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
const char *feat_c11_string_literal_prefix(void) {
    const char *a = u8"utf8";
    const unsigned short *b = u"utf16";
    const unsigned int *c = U"utf32";
    const int *d = L"wide";
    return a ? (const char *)b : (const char *)c ? (const char *)d : a;
}
