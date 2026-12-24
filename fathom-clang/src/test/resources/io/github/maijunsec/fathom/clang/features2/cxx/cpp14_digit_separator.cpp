/* R618 feature probe: CPP14.DIGIT_SEPARATOR (cpp14).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_cpp14_digit_separator(void) {
    int a = 1'000'000;
    long b = 1'000'000L;
    return (int)(a + b);
}
