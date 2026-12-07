/* R618 feature probe: CPP98.FRIEND (cpp98).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
class feat_cpp98_friend {
    int secret;
public:
    void set(int v) { secret = v; }
    friend int feat_cpp98_friend_get(feat_cpp98_friend &f);
};
int feat_cpp98_friend_get(feat_cpp98_friend &f) {
    return f.secret;
}
int feat_cpp98_friend_use(void) {
    feat_cpp98_friend f;
    f.set(1);
    return feat_cpp98_friend_get(f);
}
