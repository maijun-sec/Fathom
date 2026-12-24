/* R618 feature probe: C90.POINTERS (c90).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_c90_pointers(void) {
    int value = 7;
    int *p = &value;
    int **pp = &p;
    return **pp;
}
