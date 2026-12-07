// MISRA C++:2023 — Directive 0.3.1
// Category: Advisory (Directive)
// Analysis: Decidable, Single Translation Unit
//
// Floating-point arithmetic should be used appropriately.

#include <cstdint>

// Non-compliant: direct equality on floating-point
int32_t is_zero(double x) {
    if (x == 0.0) {         // Non-compliant — use abs(x) < epsilon
        return 1;
    }
    return 0;
}

// Non-compliant: comparing accumulated float
int32_t compare_sums(double a, double b, double c) {
    double sum1 = a + b + c;
    double sum2 = c + b + a;
    if (sum1 == sum2) {     // Non-compliant — accumulated error
        return 1;
    }
    return 0;
}

// Compliant: tolerance-based comparison
int32_t almost_equal(double x, double y, double eps) {
    double diff = x - y;
    if (diff < 0.0) diff = -diff;
    if (diff < eps) {       // Compliant
        return 1;
    }
    return 0;
}

// Compliant: integer equality
int32_t compare_ints(int32_t a, int32_t b) {
    if (a == b) {           // Compliant — integer
        return 1;
    }
    return 0;
}
