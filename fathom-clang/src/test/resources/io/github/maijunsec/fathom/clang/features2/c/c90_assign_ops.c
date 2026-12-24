/* R618 feature probe: C90.ASSIGN_OPS (c90).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_c90_assign_ops(int a) {
    int r = a;
    r += 1;
    r -= 2;
    r *= 3;
    r /= 4;
    r %= 5;
    r <<= 1;
    r >>= 1;
    r &= 7;
    r |= 8;
    r ^= 9;
    return r;
}
