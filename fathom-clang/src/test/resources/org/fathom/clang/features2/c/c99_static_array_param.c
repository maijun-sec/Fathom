/* R618 feature probe: C99.STATIC_ARRAY_PARAM (c99).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_c99_static_array_param(int a[static 4]) {
    return a[0];
}
