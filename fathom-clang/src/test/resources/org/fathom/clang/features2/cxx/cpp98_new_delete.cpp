/* R618 feature probe: CPP98.NEW_DELETE (cpp98).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_cpp98_new_delete(void) {
    int *p = new int(5);
    int v = *p;
    delete p;
    return v;
}
