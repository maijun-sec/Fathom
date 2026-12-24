/* R618 feature probe: CPP98.TRY_CATCH_THROW (cpp98).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_cpp98_try_catch_throw(int x) {
    try {
        if (x > 0) {
            throw x;
        }
        return 1;
    } catch (int e) {
        return e;
    }
}
