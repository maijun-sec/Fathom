// MISRA C++:2023 — Rule 26.3.1
// Category: Advisory
//
// std::vector<bool> discouraged.

#include <vector>
#include <cstdint>

// Non-compliant (Advisory)
std::vector<bool> bad_flags;   // Non-compliant

// Compliant: std::vector<char> or std::deque<bool>
std::vector<char> good_flags;
