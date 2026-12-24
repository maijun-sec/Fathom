/* R618 feature probe: CPP20.COROUTINE (cpp20).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
#include <coroutine>
struct feat_cpp20_coro {
    struct promise_type {
        int value;
        feat_cpp20_coro get_return_object() { return feat_cpp20_coro{}; }
        std::suspend_never initial_suspend() { return {}; }
        std::suspend_never final_suspend() noexcept { return {}; }
        void return_value(int v) { value = v; }
        void unhandled_exception() {}
        bool await_ready() { return false; }
        void await_suspend(std::suspend_never) {}
        int await_resume() { return value; }
    };
};
feat_cpp20_coro feat_cpp20_coro_fn(int n) {
    co_return n + 1;
}
int feat_cpp20_coroutine(void) {
    return 1;
}
