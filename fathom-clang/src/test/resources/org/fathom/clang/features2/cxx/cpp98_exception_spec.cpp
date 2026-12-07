/* R618 feature probe: CPP98.EXCEPTION_SPEC (cpp98).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
void feat_cpp98_exception_spec() throw(int) {
    throw 1;
}
int feat_cpp98_exception_spec_use(void) {
    return 0;
}
