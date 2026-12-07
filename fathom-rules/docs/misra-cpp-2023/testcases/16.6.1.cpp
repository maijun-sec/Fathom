// MISRA C++:2023 — Rule 16.6.1
// Category: Advisory
//
// Symmetrical operators should be non-member.

#include <cstdint>

// Non-compliant (Advisory): member operator+
struct Vec {
    int32_t x = 0, y = 0;
    Vec operator+(const Vec& other) const {  // Non-compliant
        return Vec{x + other.x, y + other.y};
    }
};

// Compliant: free function
struct Vec2 {
    int32_t x = 0, y = 0;
};
inline Vec2 operator+(const Vec2& a, const Vec2& b) {  // Compliant
    return Vec2{a.x + b.x, a.y + b.y};
}
