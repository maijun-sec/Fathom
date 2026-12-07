/* R618 feature probe: C23.THREAD_LOCAL_KEYWORD (c23).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
thread_local int feat_c23_thread_local = 7;
int feat_c23_thread_local_use(void) {
    return feat_c23_thread_local;
}
