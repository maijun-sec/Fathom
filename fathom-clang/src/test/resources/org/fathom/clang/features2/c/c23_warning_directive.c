/* R618 feature probe: C23.WARNING_DIRECTIVE (c23).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_c23_warning_directive(void) {
    return 1;
}
#pragma GCC warning "an intentional R618 probe"
