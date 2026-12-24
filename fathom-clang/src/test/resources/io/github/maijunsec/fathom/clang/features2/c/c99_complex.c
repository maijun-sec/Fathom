/* R618 feature probe: C99.COMPLEX (c99).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
#include <complex.h>
double feat_c99_complex(void) {
    double complex z = 1.0 + 2.0 * I;
    return creal(z);
}
