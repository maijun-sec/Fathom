// MISRA C++:2023 — Rule 28.3.1
// Category: Required
//
// Predicates shall not have persistent side effects.

#include <algorithm>
#include <vector>
#include <cstdint>

int32_t counter = 0;

// Non-compliant: predicate with side effect
bool side_effect_pred(int32_t x) {
    ++counter;
    return x > 0;
}

void bad(std::vector<int32_t>& v) {
    std::partition(v.begin(), v.end(), side_effect_pred);  // Non-compliant
}

// Compliant: pure predicate
bool pure_pred(int32_t x) {
    return x > 0;
}

void good(std::vector<int32_t>& v) {
    std::partition(v.begin(), v.end(), pure_pred);  // Compliant
}
