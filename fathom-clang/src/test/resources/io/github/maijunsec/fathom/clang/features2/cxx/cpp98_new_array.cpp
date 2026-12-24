/* R618 feature probe: CPP98.NEW_ARRAY (cpp98).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_cpp98_new_array(void) {
    int *a = new int[4];
    a[0] = 1;
    int v = a[0];
    delete[] a;
    return v;
}
