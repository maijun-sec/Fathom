/* R612: target-alignment fixture.
 *
 * libclang predefines the macros of the target it was built for, so the
 * same source selects different branches depending on the triple the
 * backend pins.  The branches below are the ones real projects use to
 * pick their platform-specific code, so the TAC must contain the branch
 * the project's own compiler would have taken.
 */

#include <stddef.h>

size_t r612_size_of_int(void) {
    return sizeof(int);
}

#if defined(_WIN32) && !defined(__BORLANDC__) && !defined(__MINGW32__)
int r612_msvc_only(int fd) {
    return _wopen((const wchar_t *)0, 0) + fd;
}
#elif defined(__MINGW32__)
int r612_mingw_only(int fd) {
    return fd + 1;
}
#elif defined(__linux__)
int r612_linux_only(int fd) {
    return fd + 2;
}
#else
int r612_other_only(int fd) {
    return fd + 3;
}
#endif

#if defined(__STDC__)
int r612_stdc_defined(void) {
    return 1;
}
#else
int r612_stdc_not_defined(void) {
    return 1;
}
#endif
