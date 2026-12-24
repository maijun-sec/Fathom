/* R618 feature probe: CPP23.LABEL_AT_END (cpp23).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_cpp23_label_at_end(int a) {
    if (a > 0)
        goto feat_cpp23_end;
    return 1;
feat_cpp23_end:
}
