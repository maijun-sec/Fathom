/* R618 feature probe: CPP11.USER_DEFINED_LITERAL (cpp11).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int operator""_km(unsigned long long x) {
    return (int)(x * 1000);
}
int feat_cpp11_user_defined_literal(void) {
    return 1_km;
}
