/* R618 feature probe: C99.HEX_FLOAT (c99).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
double feat_c99_hex_float(void) {
    double h = 0x1p3;
    float f = 0x1.8p1f;
    return h + (double)f;
}
