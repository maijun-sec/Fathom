/* R618 feature probe: C90.STMT_IF_SWITCH (c90).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_c90_stmt_if_switch(int a) {
    int r = 0;
    if (a > 0) {
        r = 1;
    } else if (a < 0) {
        r = 2;
    } else {
        r = 3;
    }
    switch (a) {
    case 0:
        r += 10;
        break;
    case 1:
        r += 20;
        break;
    default:
        r += 30;
        break;
    }
    return r;
}
