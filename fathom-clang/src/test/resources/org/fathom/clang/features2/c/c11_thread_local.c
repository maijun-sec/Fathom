/* R618 feature probe: C11.THREAD_LOCAL (c11).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
_Thread_local int feat_c11_thread_local = 7;
int feat_c11_thread_local_use(void) {
    return feat_c11_thread_local;
}
