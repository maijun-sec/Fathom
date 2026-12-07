/* R618 feature probe: C23.ATTR_FALLTHROUGH (c23).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_c23_attr_fallthrough(int a) {
    int r = 0;
    switch (a) {
    case 0:
        r += 1;
        [[fallthrough]];
    case 1:
        r += 2;
        break;
    default:
        r += 3;
        break;
    }
    return r;
}
