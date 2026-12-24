/* R618 feature probe: C23.ALIGNAS_KEYWORD (c23).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_c23_alignas_keyword(void) {
    alignas(16) char buf[32];
    buf[0] = 1;
    return buf[0];
}
