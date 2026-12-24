/* R618 feature probe: C90.SCALARS (c90).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_c90_scalars(void) {
    char a = 1;
    signed char b = 2;
    unsigned char c = 3;
    short d = 4;
    unsigned short e = 5;
    int f = 6;
    unsigned int g = 7;
    long h = 8;
    unsigned long i = 9;
    float j = 1.0f;
    double k = 2.0;
    long double l = 3.0L;
    return a + b + c + d + e + f + g + h + i + (int)j + (int)k + (int)l;
}
