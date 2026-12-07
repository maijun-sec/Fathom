/* R618 feature probe: C11.ATOMIC (c11).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
#include <stdatomic.h>
int feat_c11_atomic(void) {
    _Atomic int counter = 0;
    atomic_fetch_add(&counter, 1);
    return atomic_load(&counter);
}
