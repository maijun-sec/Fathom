/* R618 feature probe: CPP11.NULLPTR (cpp11).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_cpp11_nullptr(void) {
    int *p = nullptr;
    return p == nullptr ? 1 : 0;
}
