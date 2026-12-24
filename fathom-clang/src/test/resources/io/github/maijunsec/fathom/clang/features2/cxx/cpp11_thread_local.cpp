/* R618 feature probe: CPP11.THREAD_LOCAL (cpp11).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
thread_local int feat_cpp11_thread_local = 7;
int feat_cpp11_thread_local_use(void) {
    return feat_cpp11_thread_local;
}
