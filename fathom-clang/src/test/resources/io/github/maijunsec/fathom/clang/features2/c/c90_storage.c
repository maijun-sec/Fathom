/* R618 feature probe: C90.STORAGE (c90).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_c90_storage_extern = 1;
static int feat_c90_storage_static = 2;
int feat_c90_storage(void) {
    auto int a = 3;
    register int b = 4;
    return a + b + feat_c90_storage_extern + feat_c90_storage_static;
}
