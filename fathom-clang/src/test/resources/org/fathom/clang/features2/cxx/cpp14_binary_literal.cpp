/* R618 feature probe: CPP14.BINARY_LITERAL (cpp14).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_cpp14_binary_literal(void) {
    int a = 0b1010;
    int b = 0B0101;
    return a + b;
}
