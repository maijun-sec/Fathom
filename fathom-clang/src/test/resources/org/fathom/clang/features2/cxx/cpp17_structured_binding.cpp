/* R618 feature probe: CPP17.STRUCTURED_BINDING (cpp17).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_cpp17_structured_binding(void) {
    int arr[2] = {1, 2};
    auto [a, b] = arr;
    return a + b;
}
