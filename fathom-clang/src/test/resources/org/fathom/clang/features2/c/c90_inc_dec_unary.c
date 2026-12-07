/* R618 feature probe: C90.INC_DEC_UNARY (c90).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_c90_inc_dec_unary(int a) {
    int r = a++;
    r = ++a;
    r = a--;
    r = --a;
    r = *&a;
    r = a++;
    return r;
}
