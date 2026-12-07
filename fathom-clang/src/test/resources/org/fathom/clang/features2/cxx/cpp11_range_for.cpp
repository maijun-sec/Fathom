/* R618 feature probe: CPP11.RANGE_FOR (cpp11).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_cpp11_range_for(void) {
    int sum = 0;
    int data[4] = {1, 2, 3, 4};
    for (int v : data) {
        sum += v;
    }
    return sum;
}
