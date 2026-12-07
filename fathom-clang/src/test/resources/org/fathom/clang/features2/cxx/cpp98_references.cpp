/* R618 feature probe: CPP98.REFERENCES (cpp98).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
void feat_cpp98_ref_write(int &out, int in) {
    out = in;
}
int feat_cpp98_references(void) {
    int x = 0;
    feat_cpp98_ref_write(x, 5);
    return x;
}
