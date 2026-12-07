/* R618 feature probe: C11.NORETURN (c11).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
#include <stdlib.h>
_Noreturn void feat_c11_noreturn(void) {
    exit(1);
}
