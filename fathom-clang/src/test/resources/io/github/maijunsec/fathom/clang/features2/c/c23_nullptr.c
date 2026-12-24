/* R618 feature probe: C23.NULLPTR (c23).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_c23_nullptr(void) {
    void *p = nullptr;
    return p == nullptr ? 1 : 0;
}
