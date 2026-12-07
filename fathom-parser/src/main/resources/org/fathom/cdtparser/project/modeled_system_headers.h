/*
 * modeled_system_headers.h
 *
 * AUTO-GENERATED stub declarations for C / C++ standard library and common
 * platform (POSIX, Win32) headers. Shipped as a classpath resource so that
 * Eclipse CDT can be driven on a machine that does NOT have a real libc /
 * libc++ / Windows SDK installed.
 *
 * How it is used by the project-package parser:
 *   1. The content of this file is written to a per-JVM temp file.
 *   2. The temp file path is passed to ExtendedScannerInfo.getIncludeFiles()
 *      (the "forced include" hook). CDT injects it before every TU.
 *   3. The user TU's own `#include <stdio.h>` (etc.) will then be
 *      "Unresolved inclusion" but the symbols declared HERE will already
 *      be in scope, so the AST is clean.
 *
 * Conventions:
 *   - All declarations guarded by a single HELLO_SAST_MODELLED_SYSTEM_HEADERS_H.
 *   - C-only declarations sit outside any `#ifdef __cplusplus` block.
 *   - C++ STL declarations sit inside `namespace std { ... }`.
 *   - Only declarations, no definitions. Function bodies are not needed
 *     for AST parsing.
 *   - Pragmatic coverage: ~80% of typical C/C++ code uses these symbols.
 *     Boost / Qt / LLVM etc. are intentionally out of scope.
 *
 * If a real system header is available on the include path it will shadow
 * these stubs (good - use the real header when you have it). To disable
 * the model entirely, pass --no-modeled-system-headers on the CLI.
 */

#ifndef HELLO_SAST_MODELLED_SYSTEM_HEADERS_H
#define HELLO_SAST_MODELLED_SYSTEM_HEADERS_H

/* =========================================================================
 *  R618: parser-capability switches
 *
 *  The model is preprocessed by two different front-ends:
 *
 *  * Clang preprocesses it with the real compiler, so `__cplusplus` is
 *    the translation unit's real C++ standard level and a version
 *    comparison is exact.
 *
 *  * The CDT backend merges the model into the translation unit *text*
 *    and resolves the conditionals with its own textual preprocessor
 *    (`MacroTextualExpander`).  That preprocessor understands neither
 *    relational operators nor macro *values* - only "is this macro
 *    defined".  `#ifdef FATHOM_MODELLED_CXX11` would therefore be true for
 *    every C++ level, and `#ifndef FATHOM_MODELLED_CXX11` would be true as
 *    well, so a version comparison cannot be used as a gate there.
 *
 *  Every standard-level gate in this model is therefore expressed as the
 *  PRESENCE of a macro, and the front-ends supply them:
 *
 *    FATHOM_MODELLED_CXX11 / _CXX14 / _CXX17 / _CXX20
 *
 *  Clang derives them from `__cplusplus` below.  The CDT backend defines
 *  FATHOM_MODELLED_CAPS_EXPLICIT to switch the derivation off, and then
 *  defines only the levels its parser can actually take: CDT 9's legacy
 *  GNU C++ parser predates C++11 in practice (it cannot parse constexpr,
 *  decltype, noexcept or variadic templates), so it stays on C++98.
 * ========================================================================= */
#if !defined(FATHOM_MODELLED_CAPS_EXPLICIT)
#  if defined(__cplusplus)
#    if __cplusplus >= 201103L
#      define FATHOM_MODELLED_CXX11
#    endif
#    if __cplusplus >= 201402L
#      define FATHOM_MODELLED_CXX14
#    endif
#    if __cplusplus >= 201703L
#      define FATHOM_MODELLED_CXX17
#    endif
#    if __cplusplus >= 202002L
#      define FATHOM_MODELLED_CXX20
#    endif
#  endif
#endif

/* =========================================================================
 *  <stddef.h>  --  size_t, ptrdiff_t, NULL, nullptr_t, offsetof
 * ========================================================================= */
/* R612: `size_t` is a compiler built-in for *some* targets only. Clang
 * injects one for the MSVC target family, but not for the MinGW or the
 * Linux ones — so the old "Clang always predefines it" assumption only
 * held because the backend always ran with the host's (MSVC) target.
 *
 * `__SIZE_TYPE__` is the type the *target* uses for `size_t`, so a
 * typedef built from it is correct for every target. Where Clang already
 * has a `size_t`, the typedef below repeats the very same type, which C11
 * accepts (a redefinition to an identical type is legal); where it has
 * none, this is the definition that makes the model usable.
 *
 * The CDT backend has no `__SIZE_TYPE__` and no built-in `size_t`, so it
 * keeps the plain `unsigned long` spelling.
 */
#if !defined(FATHOM_MODELLED_SKIP_SIZE_T)
#  if defined(__SIZE_TYPE__)
typedef __SIZE_TYPE__   size_t;
#  else
typedef unsigned long  size_t;
#  endif
#endif
typedef long           ptrdiff_t;
typedef long           ssize_t;
/* wchar_t is a built-in keyword in C++; only typedef in C mode.
 *
 * R613: the guard needs a second condition.  The CDT backend has no way
 * to tell its parser "this is C" — CDT 9's legacy scanner is the GNU C++
 * parser and parses every file as C++ — so a C file still gets the
 * `typedef int wchar_t;` below while the parser treats `wchar_t` as a
 * keyword.  The typedef is then a syntax error, and every CDT parse of
 * every C file was reported as SYNTAX_ERROR.
 *
 * FATHOM_MODELLED_SKIP_WCHAR_T is defined by the CDT backend; Clang
 * knows the real language and keeps the typedef for C, where `wchar_t`
 * is not a keyword. */
#if !defined(__cplusplus) && !defined(FATHOM_MODELLED_SKIP_WCHAR_T)
typedef int            wchar_t;
#endif
typedef int            wint_t;
#define NULL           ((void*)0)
#define offsetof(t, m) ((size_t)&((t*)0)->m)

#if defined(__cplusplus)
namespace std {
/* R618: `decltype` and `nullptr` are C++11; in C++98 mode this
 * declaration would be a syntax error, and nothing in the C++98 part
 * of the model needs it. */
#ifdef FATHOM_MODELLED_CXX11
    typedef decltype(nullptr) nullptr_t;
#endif
}
#endif

/* =========================================================================
 *  <stdarg.h>  -  va_list, va_start, va_arg, va_end
 * ========================================================================= */
typedef __builtin_va_list va_list;
#define va_start(ap, last)  __builtin_va_start(ap, last)
#define va_arg(ap, type)    __builtin_va_arg(ap, type)
#define va_end(ap)          __builtin_va_end(ap)
#define va_copy(d, s)       __builtin_va_copy(d, s)

/* =========================================================================
 *  <stdint.h>  -  fixed-width integer types
 * ========================================================================= */
typedef signed char        int8_t;
typedef signed short       int16_t;
typedef signed int         int32_t;
typedef signed long long   int64_t;
typedef unsigned char      uint8_t;
typedef unsigned short     uint16_t;
typedef unsigned int       uint32_t;
typedef unsigned long long uint64_t;
typedef signed long long   int_least8_t;
typedef signed long long   int_least16_t;
typedef signed long long   int_least32_t;
typedef signed long long   int_least64_t;
typedef unsigned long long uint_least8_t;
typedef unsigned long long uint_least16_t;
typedef unsigned long long uint_least32_t;
typedef unsigned long long uint_least64_t;
typedef signed long long   int_fast8_t;
typedef signed long long   int_fast16_t;
typedef signed long long   int_fast32_t;
typedef signed long long   int_fast64_t;
typedef unsigned long long uint_fast8_t;
typedef unsigned long long uint_fast16_t;
typedef unsigned long long uint_fast32_t;
typedef unsigned long long uint_fast64_t;
typedef long long          intmax_t;
typedef unsigned long long uintmax_t;
typedef long long          intptr_t;
typedef unsigned long long uintptr_t;

#define INT8_MIN   (-128)
#define INT8_MAX   127
#define INT16_MIN  (-32768)
#define INT16_MAX  32767
#define INT32_MIN  (-2147483647 - 1)
#define INT32_MAX  2147483647
#define INT64_MIN  (-9223372036854775807LL - 1)
#define INT64_MAX  9223372036854775807LL
#define UINT8_MAX  255
#define UINT16_MAX 65535
#define UINT32_MAX 4294967295U
#define UINT64_MAX 18446744073709551615ULL
#define INTPTR_MIN INT64_MIN
#define INTPTR_MAX INT64_MAX
#define UINTPTR_MAX UINT64_MAX
#define SIZE_MAX   UINT64_MAX
#define PTRDIFF_MIN INT64_MIN
#define PTRDIFF_MAX INT64_MAX

/* =========================================================================
 *  <stdbool.h>  -  bool, true, false (C only; C++ has native bool)
 * ========================================================================= */
#if !defined(__cplusplus)
/* R608: `_Bool` is a keyword of C99 and later, so Clang rejects a
 * typedef for it.  The Clang backend defines FATHOM_MODELLED_SKIP_BOOL
 * and lets the keyword stand.
 *
 * R618: Clang has the keyword in *every* C mode - C89 included, where
 * it accepts `_Bool` as an extension - so the typedef is a hard error
 * there even though `__STDC_VERSION__` is undefined.  The `__has_feature`
 * test below keeps the model parseable even when the backend flag is
 * not passed; a compiler that does not have the keyword at all (the
 * CDT backend parses with the GNU C++ parser, which has no `_Bool`
 * keyword) still gets the typedef. */
#if !defined(FATHOM_MODELLED_SKIP_BOOL) && !defined(__has_feature) && (!defined(__STDC_VERSION__) || __STDC_VERSION__ < 199901L)
typedef int  _Bool;
#endif
#define bool  _Bool
#define true  1
#define false 0
#define __bool_true_false_are_defined 1
#endif

/* =========================================================================
 *  <stdio.h>  -  FILE*, printf family, fopen/fread/fwrite
 * ========================================================================= */
typedef struct _IO_FILE FILE;
typedef long            fpos_t;

extern FILE* stdin;
extern FILE* stdout;
extern FILE* stderr;

#define EOF       (-1)
#define BUFSIZ    8192
#define FILENAME_MAX 4096
#define L_tmpnam  4096
#define _IOFBF    0
#define _IOLBF    1
#define _IONBF    2

int     printf(const char* __restrict, ...);
int     fprintf(FILE* __restrict, const char* __restrict, ...);
int     sprintf(char* __restrict, const char* __restrict, ...);
int     snprintf(char* __restrict, size_t, const char* __restrict, ...);
int     vprintf(const char* __restrict, va_list);
int     vfprintf(FILE* __restrict, const char* __restrict, va_list);
int     vsprintf(char* __restrict, const char* __restrict, va_list);
int     vsnprintf(char* __restrict, size_t, const char* __restrict, va_list);

int     scanf(const char* __restrict, ...);
int     fscanf(FILE* __restrict, const char* __restrict, ...);
int     sscanf(const char* __restrict, const char* __restrict, ...);
int     vscanf(const char* __restrict, va_list);
int     vfscanf(FILE* __restrict, const char* __restrict, va_list);
int     vsscanf(const char* __restrict, const char* __restrict, va_list);

int     getchar(void);
int     putchar(int);
int     getc(FILE*);
int     putc(int, FILE*);
char*   gets(char*);
int     puts(const char*);
char*   fgets(char*, int, FILE*);
int     fputs(const char*, FILE*);

FILE*   fopen(const char*, const char*);
FILE*   freopen(const char*, const char*, FILE*);
FILE*   fdopen(int, const char*);
int     fclose(FILE*);
int     fflush(FILE*);
size_t  fread(void* __restrict, size_t, size_t, FILE* __restrict);
size_t  fwrite(const void* __restrict, size_t, size_t, FILE* __restrict);
int     fseek(FILE*, long, int);
long    ftell(FILE*);
void    rewind(FILE*);
int     fgetpos(FILE*, fpos_t*);
int     fsetpos(FILE*, const fpos_t*);
int     feof(FILE*);
int     ferror(FILE*);
void    clearerr(FILE*);
void    setbuf(FILE*, char*);
int     setvbuf(FILE*, char*, int, size_t);
int     fileno(FILE*);

int     remove(const char*);
int     rename(const char*, const char*);
FILE*   tmpfile(void);
char*   tmpnam(char*);
void    perror(const char*);

/* =========================================================================
 *  <stdlib.h>  -  malloc/free, exit, strto*, qsort/bsearch, rand
 * ========================================================================= */
#define EXIT_SUCCESS 0
#define EXIT_FAILURE 1
#define RAND_MAX     2147483647
#define MB_CUR_MAX   1

void*   malloc(size_t);
void*   calloc(size_t, size_t);
void*   realloc(void*, size_t);
void*   aligned_alloc(size_t, size_t);
void    free(void*);

void    abort(void) __attribute__((noreturn));
void    exit(int)   __attribute__((noreturn));
void    _Exit(int)  __attribute__((noreturn));
int     atexit(void (*)(void));
int     at_quick_exit(void (*)(void));

char*   getenv(const char*);
int     system(const char*);

double  strtod(const char* __restrict, char** __restrict);
float   strtof(const char* __restrict, char** __restrict);
long double strtold(const char* __restrict, char** __restrict);
long    strtol (const char* __restrict, char** __restrict, int);
long    strtoll(const char* __restrict, char** __restrict, int);
unsigned long strtoul (const char* __restrict, char** __restrict, int);
unsigned long strtoull(const char* __restrict, char** __restrict, int);

int     abs(int);
long    labs(long);
long long llabs(long long);
typedef struct { int  quot, rem; } div_t;
typedef struct { long quot, rem; } ldiv_t;
typedef struct { long long quot, rem; } lldiv_t;
div_t   div(int, int);
ldiv_t  ldiv(long, long);
lldiv_t lldiv(long long, long long);

int     rand(void);
void    srand(unsigned int);
void    srandom(unsigned int);
long    random(void);

void*   bsearch(const void*, const void*, size_t, size_t,
                int (*)(const void*, const void*));
void    qsort(void*, size_t, size_t,
              int (*)(const void*, const void*));

int     mblen(const char*, size_t);
int     mbtowc(wchar_t* __restrict, const char* __restrict, size_t);
int     wctomb(char*, wchar_t);
size_t  mbstowcs(wchar_t* __restrict, const char* __restrict, size_t);
size_t  wcstombs(char* __restrict, const wchar_t* __restrict, size_t);

#if defined(__cplusplus)
namespace std {
    using ::size_t;
    using ::malloc; using ::calloc; using ::realloc; using ::free;
    using ::exit;   using ::abort;  using ::atexit;
    using ::getenv; using ::system;
    using ::strtod; using ::strtof; using ::strtold;
    using ::strtol; using ::strtoll; using ::strtoul; using ::strtoull;
    using ::abs;    using ::labs;   using ::llabs;
    using ::div_t;  using ::ldiv_t; using ::lldiv_t;
    using ::rand;   using ::srand;
    using ::bsearch; using ::qsort;
}
#endif

/* =========================================================================
 *  <string.h>  -  memcpy/memset/strlen/strcmp/strcpy
 * ========================================================================= */
void*   memcpy(void* __restrict, const void* __restrict, size_t);
void*   memmove(void*, const void*, size_t);
void*   memset(void*, int, size_t);
int     memcmp(const void*, const void*, size_t);
void*   memchr(const void*, int, size_t);

char*   strcpy(char* __restrict, const char* __restrict);
char*   strncpy(char* __restrict, const char* __restrict, size_t);
char*   strcat(char* __restrict, const char* __restrict);
char*   strncat(char* __restrict, const char* __restrict, size_t);
int     strcmp(const char*, const char*);
int     strncmp(const char*, const char*, size_t);
int     strcoll(const char*, const char*);
size_t  strxfrm(char* __restrict, const char* __restrict, size_t);
char*   strdup(const char*);
char*   strndup(const char*, size_t);
char*   strchr(const char*, int);
char*   strrchr(const char*, int);
char*   strstr(const char*, const char*);
char*   strpbrk(const char*, const char*);
size_t  strspn(const char*, const char*);
size_t  strcspn(const char*, const char*);
char*   strtok(char* __restrict, const char* __restrict);
char*   strtok_r(char*, const char*, char**);
size_t  strlen(const char*);
char*   strerror(int);

#if defined(__cplusplus)
namespace std {
    using ::memcpy; using ::memmove; using ::memset; using ::memcmp; using ::memchr;
    using ::strcpy; using ::strncpy; using ::strcat; using ::strncat;
    using ::strcmp; using ::strncmp; using ::strcoll; using ::strxfrm;
    using ::strdup; using ::strndup;
    using ::strchr; using ::strrchr; using ::strstr; using ::strpbrk;
    using ::strspn; using ::strcspn; using ::strtok; using ::strtok_r;
    using ::strlen; using ::strerror;
}
#endif

/* =========================================================================
 *  <math.h>  -  sqrt/pow/sin/cos/log/exp/floor/ceil/fabs/M_PI
 * ========================================================================= */
#define HUGE_VAL  1e+300
#define HUGE_VALF 1e+30f
#define HUGE_VALL 1e+3000L
#define INFINITY  __builtin_huge_val()
#define NAN       __builtin_nan("")
#define MATH_ERRNO     1
#define MATH_ERREXCEPT 2

#define M_PI      3.14159265358979323846
#define M_PI_2    1.57079632679489661923
#define M_PI_4    0.78539816339744830962
#define M_E       2.71828182845904523536
#define M_LOG2E   1.44269504088896340736
#define M_LOG10E  0.43429448190325182765
#define M_LN2     0.69314718055994530942
#define M_LN10    2.30258509299404568402
#define M_SQRT2   1.41421356237309504880
#define M_SQRT1_2 0.70710678118654752440

double  acos(double);  double acosf(float);  double acosl(long double);
double  asin(double);  double asinf(float);  double asinl(long double);
double  atan(double);  double atanf(float);  double atanl(long double);
double  atan2(double, double);
double  cos(double);   double cosf(float);   double cosl(long double);
double  sin(double);   double sinf(float);   double sinl(long double);
double  tan(double);   double tanf(float);   double tanl(long double);
double  acosh(double);
double  asinh(double);
double  atanh(double);
double  cosh(double);
double  sinh(double);
double  tanh(double);
double  exp(double);   double expf(float);   double expl(long double);
double  exp2(double);
double  expm1(double);
double  log(double);   double logf(float);   double logl(long double);
double  log10(double);
double  log1p(double);
double  log2(double);
double  pow(double, double);
double  sqrt(double);  double sqrtf(float);  double sqrtl(long double);
double  cbrt(double);
double  ceil(double);  double ceilf(float);  double ceill(long double);
double  floor(double); double floorf(float); double floorl(long double);
double  fabs(double);  double fabsf(float);  double fabsl(long double);
double  round(double); double roundf(float); double roundl(long double);
long    lrint(double); long long llrint(double);
double  fmod(double, double);
double  remainder(double, double);
double  fmax(double, double); double fmin(double, double);
double  frexp(double, int*);  double ldexp(double, int);
double  modf(double, double*);
double  hypot(double, double);
double  erf(double);    double erfc(double);
double  lgamma(double); double tgamma(double);
double  copysign(double, double);
double  nearbyint(double);
double  nextafter(double, double);
double  scalbn(double, int);

#if defined(__cplusplus)
namespace std {
    using ::acos; using ::asin; using ::atan; using ::atan2;
    using ::cos; using ::sin; using ::tan;
    using ::cosh; using ::sinh; using ::tanh;
    using ::exp; using ::log; using ::log10; using ::pow; using ::sqrt;
    using ::ceil; using ::floor; using ::fabs;
    using ::fmod; using ::frexp; using ::ldexp; using ::modf;
}
#endif

/* =========================================================================
 *  <ctype.h>  -  isdigit / isalpha / isspace / toupper / tolower
 * ========================================================================= */
int     isalnum(int);
int     isalpha(int);
int     iscntrl(int);
int     isdigit(int);
int     isgraph(int);
int     islower(int);
int     isprint(int);
int     ispunct(int);
int     isspace(int);
int     isupper(int);
int     isxdigit(int);
int     tolower(int);
int     toupper(int);

/* =========================================================================
 *  <limits.h>  -  INT_MAX / INT_MIN / CHAR_BIT / LONG_MAX / ...
 * ========================================================================= */
#define CHAR_BIT   8
#define SCHAR_MIN  (-128)
#define SCHAR_MAX  127
#define UCHAR_MAX  255
#define CHAR_MIN   SCHAR_MIN
#define CHAR_MAX   SCHAR_MAX
#define SHRT_MIN   (-32768)
#define SHRT_MAX   32767
#define USHRT_MAX  65535
#define INT_MIN    (-2147483647 - 1)
#define INT_MAX    2147483647
#define UINT_MAX   4294967295U
#define LONG_MIN   (-9223372036854775807L - 1)
#define LONG_MAX   9223372036854775807L
#define ULONG_MAX  18446744073709551615UL
#define LLONG_MIN  (-9223372036854775807LL - 1)
#define LLONG_MAX  9223372036854775807LL
#define ULLONG_MAX 18446744073709551615ULL

/* =========================================================================
 *  <float.h>  -  FLT_MAX / DBL_MAX / FLT_EPSILON
 * ========================================================================= */
#define FLT_RADIX       2
#define FLT_MANT_DIG    24
#define DBL_MANT_DIG    53
#define LDBL_MANT_DIG   64
#define FLT_DIG         6
#define DBL_DIG         15
#define FLT_MIN_EXP     (-125)
#define DBL_MIN_EXP     (-1021)
#define FLT_MIN         1.17549435e-38F
#define DBL_MIN         2.2250738585072014e-308
#define FLT_MAX         3.40282347e+38F
#define DBL_MAX         1.7976931348623157e+308
#define FLT_EPSILON     1.1920929e-7F
#define DBL_EPSILON     2.220446049250313e-16

/* =========================================================================
 *  <errno.h>  -  errno + POSIX error codes
 * ========================================================================= */
extern int errno;
#define EPERM    1
#define ENOENT   2
#define ESRCH    3
#define EINTR    4
#define EIO      5
#define EBADF    9
#define ECHILD   10
#define EAGAIN   11
#define ENOMEM   12
#define EACCES   13
#define EFAULT   14
#define EBUSY    16
#define EEXIST   17
#define EXDEV    18
#define ENODEV   19
#define EINVAL   22
#define ENFILE   23
#define EMFILE   24
#define ENOSPC   28
#define EROFS    30
#define EPIPE    32
#define ERANGE   34
#define EDEADLK  35
#define ENAMETOOLONG 36
#define ENOSYS   38

/* =========================================================================
 *  <assert.h>
 * ========================================================================= */
#if defined(NDEBUG)
#  define assert(x) ((void)0)
#else
extern void __assert_fail(const char*, const char*, unsigned, const char*) __attribute__((noreturn));
#  define assert(x) ((x) ? (void)0 : __assert_fail(#x, __FILE__, __LINE__, __func__))
#endif

/* =========================================================================
 *  <signal.h>
 * ========================================================================= */
#define SIG_DFL ((void (*)(int))0)
#define SIG_IGN ((void (*)(int))1)
#define SIG_ERR ((void (*)(int))-1)

#define SIGHUP    1
#define SIGINT    2
#define SIGQUIT   3
#define SIGILL    4
#define SIGTRAP   5
#define SIGABRT   6
#define SIGBUS    7
#define SIGFPE    8
#define SIGKILL   9
#define SIGUSR1   10
#define SIGSEGV   11
#define SIGUSR2   12
#define SIGPIPE   13
#define SIGALRM   14
#define SIGTERM   15
#define SIGCHLD   17
#define SIGCONT   18
#define SIGSTOP   19
#define SIGTSTP   20
#define SIGTTIN   21
#define SIGTTOU   22
#define SIGURG    23
#define SIGXCPU   24
#define SIGXFSZ   25
#define SIGVTALRM 26
#define SIGPROF   27
#define SIGWINCH  28
#define SIGIO     29
#define SIGPWR    30
#define SIGSYS    31

typedef int sig_atomic_t;
typedef void (*sighandler_t)(int);
int      raise(int);
void     (*signal(int, void (*)(int)))(int);
int      kill(int, int);
int      sigaction(int, const void*, void*);

/* =========================================================================
 *  <setjmp.h>
 * ========================================================================= */
typedef long jmp_buf[8];
int  setjmp(jmp_buf);
void longjmp(jmp_buf, int);

/* =========================================================================
 *  <time.h>
 * ========================================================================= */
typedef long time_t;
typedef long clock_t;
struct tm {
    int tm_sec, tm_min, tm_hour, tm_mday, tm_mon, tm_year, tm_wday, tm_yday, tm_isdst;
};
#define CLOCKS_PER_SEC 1000000
#define NULL ((void*)0)
time_t time(time_t*);
clock_t clock(void);
double  difftime(time_t, time_t);
time_t  mktime(struct tm*);
struct tm* gmtime(const time_t*);
struct tm* localtime(const time_t*);
char*   asctime(const struct tm*);
char*   ctime(const time_t*);
size_t  strftime(char* __restrict, size_t, const char* __restrict, const struct tm* __restrict);

/* =========================================================================
 *  <locale.h>
 * ========================================================================= */
struct lconv {
    char* decimal_point;
    char* thousands_sep;
    char* grouping;
    char* int_curr_symbol; char* currency_symbol; char* mon_decimal_point;
    char* mon_thousands_sep; char* mon_grouping; char* positive_sign;
    char* negative_sign; char* int_frac_digits; char* frac_digits;
    char* p_cs_precedes; char* p_sep_by_space; char* n_cs_precedes;
    char* n_sep_by_space; char* p_sign_posn; char* n_sign_posn;
    char* int_p_cs_precedes; char* int_p_sep_by_space; char* int_n_cs_precedes;
    char* int_n_sep_by_space; char* int_p_sign_posn; char* int_n_sign_posn;
};
#define LC_ALL      0
#define LC_COLLATE  1
#define LC_CTYPE    2
#define LC_MONETARY 3
#define LC_NUMERIC  4
#define LC_TIME     5
struct lconv* localeconv(void);
char* setlocale(int, const char*);

/* =========================================================================
 *  <stdalign.h>  (C11) - alignas / alignof
 * ========================================================================= */
#if defined(__cplusplus)
#  define alignas _Alignas
#  define alignof _Alignof
#else
#  define alignas _Alignas
#  define alignof _Alignof
#endif

/* =========================================================================
 *  <io.h> / <fcntl.h>  -  the Windows CRT's low-level file I/O
 * =========================================================================
 *  Projects that target the Windows CRT call these directly (zlib's
 *  gzlib.c opens files with _wopen).  Without a declaration they are
 *  implicit calls, which ISO C99 rejects — the parse then reports an
 *  error for every use.
 */
int      _open(const char*, int, ...);
int      _wopen(const wchar_t*, int, ...);
int      _close(int);
long     _lseek(int, long, int);
long long _lseeki64(int, long long, int);
int      _read(int, void*, unsigned int);
int      _write(int, const void*, unsigned int);
int      _commit(int);
long     _tell(int);
long long _telli64(int);
int      _fileno(void*);

/* =========================================================================
 *  POSIX / Linux  (compiled always - users typically use these names)
 * ========================================================================= */

/* ---- <sys/types.h> ---- */
typedef int             pid_t;
typedef int             uid_t;
typedef int             gid_t;
typedef unsigned char   u_char;
typedef unsigned short  u_short;
typedef unsigned int    u_int;
typedef unsigned long   u_long;
typedef unsigned long   dev_t;
typedef long            off_t;
typedef unsigned long   ino_t;
typedef unsigned int    mode_t;
typedef unsigned int    nlink_t;
typedef long            blksize_t;
typedef long            blkcnt_t;
typedef unsigned long   useconds_t;

/* ---- <unistd.h> ---- */
#define STDIN_FILENO  0
#define STDOUT_FILENO 1
#define STDERR_FILENO 2
extern char**  environ;
extern char*   optarg;
extern int     optind, opterr, optopt, optreset;
unsigned int   sleep(unsigned int);
int            usleep(unsigned int);
int            close(int);
ssize_t        read(int, void*, size_t);
ssize_t        write(int, const void*, size_t);
ssize_t        pread(int, void*, size_t, off_t);
ssize_t        pwrite(int, const void*, size_t, off_t);
off_t          lseek(int, off_t, int);
int            fsync(int);
int            fdatasync(int);
int            dup(int);
int            dup2(int, int);
int            pipe(int[2]);
int            isatty(int);
int            chdir(const char*);
int            fchdir(int);
char*          getcwd(char*, size_t);
int            unlink(const char*);
int            rmdir(const char*);
int            access(const char*, int);
pid_t          fork(void);
pid_t          getpid(void);
pid_t          getppid(void);
uid_t          getuid(void);
uid_t          geteuid(void);
gid_t          getgid(void);
gid_t          getegid(void);
int            setuid(uid_t);
int            setgid(gid_t);
int            execve(const char*, char* const[], char* const[]);
int            execvp(const char*, char* const[]);
int            execlp(const char*, const char*, ...);
void           _exit(int);
int            link(const char*, const char*);
long           sysconf(int);
int            gethostname(char*, size_t);
int            sethostname(const char*, size_t);
int            getopt(int, char* const[], const char*);

/* ---- <sys/stat.h> ---- */
struct stat {
    dev_t     st_dev;
    ino_t     st_ino;
    mode_t    st_mode;
    nlink_t   st_nlink;
    uid_t     st_uid;
    gid_t     st_gid;
    int       st_blksize;
    int       st_blocks;
    off_t     st_size;
    time_t    st_atime;
    time_t    st_mtime;
    time_t    st_ctime;
};
#define S_IFMT   0170000
#define S_IFDIR  0040000
#define S_IFCHR  0020000
#define S_IFBLK  0060000
#define S_IFREG  0100000
#define S_IFIFO  0010000
#define S_IFLNK  0120000
#define S_IFSOCK 0140000
#define S_ISDIR(m)  (((m) & S_IFMT) == S_IFDIR)
#define S_ISCHR(m)  (((m) & S_IFMT) == S_IFCHR)
#define S_ISBLK(m)  (((m) & S_IFMT) == S_IFBLK)
#define S_ISREG(m)  (((m) & S_IFMT) == S_IFREG)
#define S_ISFIFO(m) (((m) & S_IFMT) == S_IFIFO)
#define S_ISLNK(m)  (((m) & S_IFMT) == S_IFLNK)
#define S_ISSOCK(m) (((m) & S_IFMT) == S_IFSOCK)
#define S_ISUID 04000
#define S_ISGID 02000
#define S_ISVTX 01000
#define S_IRUSR 0400
#define S_IWUSR 0200
#define S_IXUSR 0100
#define S_IRWXU 0700
#define S_IRGRP 0040
#define S_IWGRP 0020
#define S_IXGRP 0010
#define S_IRWXG 0070
#define S_IROTH 0004
#define S_IWOTH 0002
#define S_IXOTH 0001
#define S_IRWXO 0007
int    stat(const char*, struct stat*);
int    fstat(int, struct stat*);
int    lstat(const char*, struct stat*);
int    chmod(const char*, mode_t);
int    fchmod(int, mode_t);
int    mkdir(const char*, mode_t);
mode_t umask(mode_t);

/* ---- <fcntl.h> ---- */
#define O_RDONLY   0x0000
#define O_WRONLY   0x0001
#define O_RDWR     0x0002
#define O_CREAT    0x0040
#define O_EXCL     0x0080
#define O_NOCTTY   0x0100
#define O_TRUNC    0x0200
#define O_APPEND   0x0400
#define O_NONBLOCK 0x0800
#define O_SYNC     0x101000
#define O_ASYNC    0x2000
#define O_DIRECTORY 0x0100000
#define O_NOFOLLOW 0x0200000
#define O_CLOEXEC  0x80000
int    open(const char*, int, ...);
int    openat(int, const char*, int, ...);
int    creat(const char*, mode_t);
int    fcntl(int, int, ...);

/* ---- <pthread.h> (modeled only - pthread uses opaque types in reality) ---- */
typedef unsigned long pthread_t;
typedef struct { int __data[12]; } pthread_mutex_t;
typedef struct { int __data[12]; } pthread_cond_t;
typedef struct { int __data; }   pthread_once_t;
#define PTHREAD_MUTEX_INITIALIZER  { { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 } }
#define PTHREAD_COND_INITIALIZER   { { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 } }
#define PTHREAD_ONCE_INIT          { 0 }
int pthread_create(pthread_t*, const void*, void* (*)(void*), void*);
int pthread_join(pthread_t, void**);
int pthread_detach(pthread_t);
void pthread_exit(void*) __attribute__((noreturn));
int pthread_cancel(pthread_t);
int pthread_mutex_init(pthread_mutex_t*, const void*);
int pthread_mutex_destroy(pthread_mutex_t*);
int pthread_mutex_lock(pthread_mutex_t*);
int pthread_mutex_trylock(pthread_mutex_t*);
int pthread_mutex_unlock(pthread_mutex_t*);
int pthread_cond_init(pthread_cond_t*, const void*);
int pthread_cond_destroy(pthread_cond_t*);
int pthread_cond_wait(pthread_cond_t*, pthread_mutex_t*);
int pthread_cond_signal(pthread_cond_t*);
int pthread_cond_broadcast(pthread_cond_t*);
int pthread_once(pthread_once_t*, void (*)(void));

/* ---- <dirent.h> ---- */
typedef struct __dirstream DIR;
struct dirent {
    ino_t          d_ino;
    unsigned long  d_off;
    unsigned short d_reclen;
    unsigned char  d_type;
    char           d_name[256];
};
#define DT_UNKNOWN 0
#define DT_FIFO    1
#define DT_CHR     2
#define DT_DIR     4
#define DT_BLK     6
#define DT_REG     8
#define DT_LNK     10
#define DT_SOCK    12
DIR*           opendir(const char*);
DIR*           fdopendir(int);
struct dirent* readdir(DIR*);
int            readdir_r(DIR*, struct dirent*, struct dirent**);
void           rewinddir(DIR*);
int            closedir(DIR*);

/* =========================================================================
 *  Win32 / <windows.h>  -  minimal subset
 * ========================================================================= */
#if defined(_WIN32) || defined(_MSC_VER)

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN 1
#endif

typedef void*          HANDLE;
typedef HANDLE         HMODULE;
typedef HANDLE         HINSTANCE;
typedef long           LONG;
typedef unsigned long  DWORD;
typedef unsigned int   UINT;
typedef int            BOOL;
typedef int            INT;
typedef unsigned short WORD;
typedef unsigned char  BYTE;
typedef char*          LPSTR;
typedef const char*    LPCSTR;
typedef wchar_t*       LPWSTR;
typedef const wchar_t* LPCWSTR;
typedef size_t         SIZE_T;
typedef long           HRESULT;
typedef long           LPARAM;
typedef long           WPARAM;
typedef long long      LONGLONG;
typedef unsigned long  ULONG;
typedef unsigned short USHORT;
typedef unsigned short ATOM;
typedef struct tagPOINT { LONG x, y; } POINT;
typedef struct tagRECT  { LONG left, top, right, bottom; } RECT;
typedef struct _SECURITY_ATTRIBUTES {
    DWORD  nLength;
    void*  lpSecurityDescriptor;
    BOOL   bInheritHandle;
} SECURITY_ATTRIBUTES, *LPSECURITY_ATTRIBUTES;

#define NULL          0
#define TRUE          1
#define FALSE         0
#define INVALID_HANDLE_VALUE ((HANDLE)(long)-1)
#define MAX_PATH      260
#define STD_INPUT_HANDLE  ((DWORD)-10)
#define STD_OUTPUT_HANDLE ((DWORD)-11)
#define STD_ERROR_HANDLE  ((DWORD)-12)

HANDLE CreateFileA(LPCSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
BOOL   DeleteFileA(LPCSTR);
BOOL   CloseHandle(HANDLE);
BOOL   ReadFile(HANDLE, void*, DWORD, DWORD*, void*);
BOOL   WriteFile(HANDLE, const void*, DWORD, DWORD*, void*);
DWORD  GetLastError(void);
void   SetLastError(DWORD);
HANDLE GetStdHandle(DWORD);
HANDLE CreateThread(void*, SIZE_T, unsigned long (*)(void*), void*, DWORD, DWORD);
void   Sleep(DWORD);
DWORD  GetTickCount(void);
void   ExitProcess(UINT);
HANDLE LoadLibraryA(LPCSTR);
void*  GetProcAddress(HANDLE, LPCSTR);
BOOL   FreeLibrary(HANDLE);
int    MessageBoxA(HANDLE, LPCSTR, LPCSTR, UINT);

#endif /* _WIN32 */

/* =========================================================================
 *  <complex.h>  --  _Complex, complex, I, creal/cimag
 *
 *  R618: the model had no complex support at all, so a C99 file that
 *  included <complex.h> failed with "call to undeclared library
 *  function 'creal'".  The spelling is the C one (`_Complex`); C++ has
 *  its own `std::complex` further down, so the C macros stay out of the
 *  C++ branch.
 *
 *  `_Complex` / `_Imaginary` are C99 keywords.  The model is merged into
 *  every translation unit that includes any modelled header, so a C90
 *  translation unit would see them as unknown identifiers - and the
 *  `complex` / `imaginary` macros would even eat a user identifier of
 *  the same name.  The whole section is therefore C99-and-later only.
 * ========================================================================= */
#if !defined(__cplusplus) && defined(__STDC_VERSION__) && __STDC_VERSION__ >= 199901L
#define complex          _Complex
#define imaginary        _Imaginary
#define I                (__extension__ 1.0iF)
double creal(double _Complex z);
double cimag(double _Complex z);
double _Complex conj(double _Complex z);
#endif

/* =========================================================================
 *  <stdatomic.h>  --  the C11 atomic operations
 *
 *  R618: same story — a C11 file that included <stdatomic.h> reported
 *  "call to undeclared function 'atomic_fetch_add'".  The operations
 *  are macros over the plain C operators, which is enough for the
 *  parser to see a call with an atomic argument.
 *
 *  `_Atomic` is a C11 keyword.  For the same reason as <complex.h> above
 *  the section is C11-and-later only: in a C90 / C99 translation unit
 *  `_Atomic` is an unknown identifier, and the model is merged into
 *  every translation unit that includes any modelled header.
 * ========================================================================= */
#if !defined(__cplusplus) && defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
#define ATOMIC_VAR_INIT(value) (value)
#define atomic_init(obj, value) ((void)(*(obj) = (value)))
#define atomic_load(obj)       (*(obj))
#define atomic_store(obj, value) ((void)(*(obj) = (value)))
#define atomic_exchange(obj, value) __extension__ ({ \
    __typeof__(*(obj)) __old = *(obj); *(obj) = (value); __old; })
#define atomic_compare_exchange_strong(obj, expected, desired) ((void)(*(obj) == *(expected) ? ((void)(*(expected) = (desired)), 1) : 0))
#define atomic_fetch_add(obj, value) ((*(obj) += (value)) - (value))
#define atomic_fetch_sub(obj, value) ((*(obj) -= (value)) + (value))
#define atomic_fetch_or(obj, value)  __extension__ ({ \
    __typeof__(*(obj)) __old = *(obj); *(obj) |= (value); __old; })
#define atomic_fetch_and(obj, value) __extension__ ({ \
    __typeof__(*(obj)) __old = *(obj); *(obj) &= (value); __old; })
#define atomic_fetch_xor(obj, value) __extension__ ({ \
    __typeof__(*(obj)) __old = *(obj); *(obj) ^= (value); __old; })
typedef _Atomic int              atomic_int;
typedef _Atomic unsigned int     atomic_uint;
typedef _Atomic long             atomic_long;
typedef _Atomic unsigned long    atomic_ulong;
typedef _Atomic long long        atomic_llong;
typedef _Atomic unsigned long long atomic_ullong;
typedef _Atomic int              atomic_flag;
typedef _Atomic bool             atomic_bool;
#endif

/* =========================================================================
 *  C++ standard library (only meaningful when parsed as C++)
 * ========================================================================= */
#if defined(__cplusplus)

/* R618: C++98 has neither `noexcept` nor `nullptr`.  The model keeps a
 * single spelling of the C++ standard library and maps the two keywords
 * onto their C++98 equivalents, so that a type which exists in C++98
 * (std::string, std::vector, std::map, std::set, the stream classes ...)
 * stays visible in C++98 mode.  Without this the C++98 translation units
 * could not even name the types they use. */
#ifndef FATHOM_MODELLED_CXX11
#define FATHOM_MODELLED_NOEXCEPT
#else
#define FATHOM_MODELLED_NOEXCEPT noexcept
#endif

namespace std {

/* ---------- <utility> ---------- */
template <class T> void swap(T&, T&);

/* R618: std::pair is a C++98 type and has to stay visible in every
 * C++ mode.  Its move overloads are C++11, so they are left out of the
 * model: the copy overloads below bind to rvalues as well, which keeps
 * every use of std::pair parseable in all C++ modes. */
template <class T1, class T2>
struct pair {
    T1 first;
    T2 second;
    pair();
    pair(const T1& a, const T2& b);
    template<class U1, class U2> pair(const pair<U1, U2>& p);
    pair& operator=(const pair&);
    void swap(pair&);
};
template <class T1, class T2>
bool operator==(const pair<T1,T2>&, const pair<T1,T2>&);
template <class T1, class T2>
bool operator!=(const pair<T1,T2>&, const pair<T1,T2>&);
template <class T1, class T2>
bool operator< (const pair<T1,T2>&, const pair<T1,T2>&);
template <class T1, class T2>
bool operator<=(const pair<T1,T2>&, const pair<T1,T2>&);
template <class T1, class T2>
bool operator> (const pair<T1,T2>&, const pair<T1,T2>&);
template <class T1, class T2>
bool operator>=(const pair<T1,T2>&, const pair<T1,T2>&);
template <class T1, class T2>
void swap(pair<T1,T2>&, pair<T1,T2>&);
template <class T1, class T2>
pair<T1, T2> make_pair(T1, T2);

/* ---------- <functional> (C++98: std::less) ---------- */
/* R618: std::less is the default comparator of the associative
 * containers.  The old default was `void`, which made the modelled
 * `const Compare&` constructor of std::map / std::set form a reference
 * to void as soon as the container was instantiated. */
template <class T> struct less { bool operator()(const T&, const T&) const; };

#ifdef FATHOM_MODELLED_CXX11
/* ---------- <utility> (C++11: move / forward) ---------- */
template <class T> struct remove_reference       { typedef T type; };
template <class T> struct remove_reference<T&>   { typedef T type; };
template <class T> struct remove_reference<T&&>  { typedef T type; };

template <class T>
inline typename remove_reference<T>::type&& move(T&& t) { return static_cast<typename remove_reference<T>::type&&>(t); }

template <class T>
inline T&& forward(typename remove_reference<T>::type& t)  { return static_cast<T&&>(t); }
template <class T>
inline T&& forward(typename remove_reference<T>::type&& t) { return static_cast<T&&>(t); }
#endif /* FATHOM_MODELLED_CXX11 */

/* ---------- <initializer_list> ---------- */
#ifdef FATHOM_MODELLED_CXX11
template <class E>
class initializer_list {
public:
    typedef size_t    size_type;
    typedef const E   value_type;
    typedef const E&  reference;
    typedef const E&  const_reference;
    typedef const E*  iterator;
    typedef const E*  const_iterator;
    initializer_list();
    size_t size() const FATHOM_MODELLED_NOEXCEPT;
    const E* begin()  const FATHOM_MODELLED_NOEXCEPT;
    const E* end()    const FATHOM_MODELLED_NOEXCEPT;
};
#endif /* FATHOM_MODELLED_CXX11 */

/* ---------- <type_traits> ---------- */
#ifdef FATHOM_MODELLED_CXX11
template <class T, class U> struct is_same        { static constexpr bool value = false; };
template <class T>          struct is_same<T, T>   { static constexpr bool value = true;  };
template <class T>          struct is_const        { static constexpr bool value = false; };
template <class T>          struct is_const<const T> { static constexpr bool value = true; };
template <class T>          struct is_pointer      { static constexpr bool value = false; };
template <class T>          struct is_pointer<T*>  { static constexpr bool value = true;  };
template <class T>          struct is_reference    { static constexpr bool value = false; };
template <class T>          struct is_reference<T&>  { static constexpr bool value = true; };
template <class T>          struct is_reference<T&&> { static constexpr bool value = true; };
template <class T>          struct is_void         { static constexpr bool value = false; };
template <>                 struct is_void<void>   { static constexpr bool value = true;  };
template <class T>          constexpr bool is_same_v       = is_same<T, T>::value;
template <class T>          constexpr bool is_const_v      = is_const<T>::value;
template <class T>          constexpr bool is_pointer_v    = is_pointer<T>::value;
template <class T>          constexpr bool is_reference_v  = is_reference<T>::value;
template <class T>          constexpr bool is_void_v       = is_void<T>::value;

/* R618: std::common_type is needed by the <chrono> duration operators.
 * The model only models the "first argument wins" case. */
template <class T, class U> struct common_type    { typedef T type; };
#endif /* FATHOM_MODELLED_CXX11 */

/* ---------- <string> (basic_string<char>) ---------- */
/* R618: std::basic_string is a C++98 type and has to stay visible in
 * every C++ mode.  The members that use C++11 syntax are guarded
 * individually; `noexcept` is mapped through FATHOM_MODELLED_NOEXCEPT
 * because C++98 has no such keyword. */
template <class CharT, class Traits = void, class Allocator = void>
class basic_string {
public:
    typedef CharT                                     value_type;
    typedef size_t                                    size_type;
    typedef ptrdiff_t                                 difference_type;
    /* R618: the modelled Allocator defaults to `void`, and a member
     * typedef naming `Allocator::reference` breaks every instantiation
     * of std::string (the class body is instantiated as soon as the
     * user writes `std::string s;`).  The model therefore spells the
     * pointer / reference types out directly. */
    typedef CharT&                                    reference;
    typedef const CharT&                              const_reference;
    typedef CharT*                                    pointer;
    typedef const CharT*                              const_pointer;
    typedef CharT*                                    iterator;
    typedef const CharT*                              const_iterator;

    basic_string();
    basic_string(const CharT* s);
    basic_string(const CharT* s, size_type n);
    basic_string(const basic_string& str);
    basic_string(const basic_string& str, size_type pos, size_type n);
    basic_string(size_type n, CharT c);
    basic_string(const CharT* first, const CharT* last);
    ~basic_string();

    basic_string& operator=(const basic_string&);
    basic_string& operator=(const CharT*);

    iterator                begin()        FATHOM_MODELLED_NOEXCEPT;
    const_iterator          begin()  const FATHOM_MODELLED_NOEXCEPT;
    iterator                end()          FATHOM_MODELLED_NOEXCEPT;
    const_iterator          end()    const FATHOM_MODELLED_NOEXCEPT;

    const CharT* c_str() const FATHOM_MODELLED_NOEXCEPT;
    size_type   size()  const FATHOM_MODELLED_NOEXCEPT;
    size_type   length() const FATHOM_MODELLED_NOEXCEPT;
    bool        empty() const FATHOM_MODELLED_NOEXCEPT;
    void        clear() FATHOM_MODELLED_NOEXCEPT;
    void        reserve(size_type);
    void        resize(size_type);
    void        resize(size_type, CharT);
    size_type   max_size() const FATHOM_MODELLED_NOEXCEPT;
    size_type   capacity() const FATHOM_MODELLED_NOEXCEPT;

    CharT&       operator[](size_type);
    const CharT& operator[](size_type) const;
    CharT&       at(size_type);
    const CharT& at(size_type) const;

    basic_string& operator+=(const basic_string&);
    basic_string& operator+=(const CharT*);
    basic_string& operator+=(CharT);
    basic_string& append(const basic_string&);
    basic_string& append(const CharT*);
    basic_string& append(const CharT*, size_type);
    basic_string& append(size_type, CharT);
    void          push_back(CharT);

    int  compare(const basic_string&) const FATHOM_MODELLED_NOEXCEPT;
    int  compare(const CharT*) const;
    size_type find(const basic_string&, size_type pos = 0) const FATHOM_MODELLED_NOEXCEPT;
    size_type find(const CharT*, size_type pos = 0) const;
    size_type find(CharT, size_type pos = 0) const FATHOM_MODELLED_NOEXCEPT;
    size_type rfind(const basic_string&, size_type pos = npos) const FATHOM_MODELLED_NOEXCEPT;
    size_type rfind(const CharT*, size_type pos = npos) const;
    size_type rfind(CharT, size_type pos = npos) const FATHOM_MODELLED_NOEXCEPT;
    size_type find_first_of(const CharT*, size_type pos = 0) const;
    size_type find_last_of(const CharT*, size_type pos = npos) const;
    basic_string substr(size_type pos = 0, size_type n = npos) const;

    static const size_type npos = static_cast<size_type>(-1);

#ifdef FATHOM_MODELLED_CXX11
    /* R618: move semantics, the null-terminated `data()` view and the
     * const iterators are C++11 additions. */
    basic_string(basic_string&& str) FATHOM_MODELLED_NOEXCEPT;
    basic_string& operator=(basic_string&&) FATHOM_MODELLED_NOEXCEPT;
    const_iterator          cbegin() const FATHOM_MODELLED_NOEXCEPT;
    const_iterator          cend()   const FATHOM_MODELLED_NOEXCEPT;
    const CharT* data()  const FATHOM_MODELLED_NOEXCEPT;
#endif
};
typedef basic_string<char>    string;
typedef basic_string<wchar_t> wstring;

template <class CharT, class Traits, class Alloc>
basic_string<CharT, Traits, Alloc> operator+(const basic_string<CharT, Traits, Alloc>&, const basic_string<CharT, Traits, Alloc>&);
template <class CharT, class Traits, class Alloc>
basic_string<CharT, Traits, Alloc> operator+(const basic_string<CharT, Traits, Alloc>&, const CharT*);
template <class CharT, class Traits, class Alloc>
basic_string<CharT, Traits, Alloc> operator+(const CharT*, const basic_string<CharT, Traits, Alloc>&);
template <class CharT, class Traits, class Alloc>
bool operator==(const basic_string<CharT, Traits, Alloc>&, const basic_string<CharT, Traits, Alloc>&);
template <class CharT, class Traits, class Alloc>
bool operator==(const basic_string<CharT, Traits, Alloc>&, const CharT*);
template <class CharT, class Traits, class Alloc>
bool operator!=(const basic_string<CharT, Traits, Alloc>&, const basic_string<CharT, Traits, Alloc>&);
template <class CharT, class Traits, class Alloc>
bool operator< (const basic_string<CharT, Traits, Alloc>&, const basic_string<CharT, Traits, Alloc>&);

#ifdef FATHOM_MODELLED_CXX11
/* R618: std::to_string and the std::sto* family are C++11 additions. */
string to_string(int);
string to_string(long);
string to_string(long long);
string to_string(unsigned);
string to_string(unsigned long);
string to_string(unsigned long long);
string to_string(float);
string to_string(double);
string to_string(long double);
int    stoi(const string&, size_t* = nullptr, int = 10);
long   stol(const string&, size_t* = nullptr, int = 10);
long long stoll(const string&, size_t* = nullptr, int = 10);
float  stof(const string&, size_t* = nullptr);
double stod(const string&, size_t* = nullptr);
#endif /* FATHOM_MODELLED_CXX11 */

/* ---------- <exception> / <stdexcept> ---------- */
/* R618: std::exception and the standard exception hierarchy are C++98
 * types; only std::exception_ptr is C++11. */
class exception {
public:
    exception();
    exception(const exception&);
    exception& operator=(const exception&);
    virtual ~exception();
    virtual const char* what() const FATHOM_MODELLED_NOEXCEPT;
};
class logic_error      : public exception { public: explicit logic_error(const std::string&); };
class domain_error     : public logic_error { public: explicit domain_error(const std::string&); };
class invalid_argument : public logic_error { public: explicit invalid_argument(const std::string&); };
class length_error     : public logic_error { public: explicit length_error(const std::string&); };
class out_of_range     : public logic_error { public: explicit out_of_range(const std::string&); };
class runtime_error    : public exception { public: explicit runtime_error(const std::string&); };
class range_error      : public runtime_error { public: explicit range_error(const std::string&); };
class overflow_error   : public runtime_error { public: explicit overflow_error(const std::string&); };
class underflow_error  : public runtime_error { public: explicit underflow_error(const std::string&); };

#ifdef FATHOM_MODELLED_CXX11
/* R618: std::exception_ptr is used by the C++20 coroutine traits. */
class exception_ptr {
public:
    exception_ptr();
    explicit operator bool() const FATHOM_MODELLED_NOEXCEPT;
    void* native_handle() const FATHOM_MODELLED_NOEXCEPT;
};
#endif /* FATHOM_MODELLED_CXX11 */

/* ---------- <vector> ---------- */
/* R618: std::vector is a C++98 type and has to stay visible in every
 * C++ mode; the C++11-only members are guarded individually. */
template <class T, class Allocator = void>
class vector {
public:
    typedef T                                value_type;
    /* R618: see basic_string - the modelled Allocator defaults to
     * `void`, so the pointer / reference types are spelled out here
     * as well; otherwise every std::vector instantiation fails. */
    typedef T&                               reference;
    typedef const T&                         const_reference;
    typedef T*                               pointer;
    typedef const T*                         const_pointer;
    typedef size_t                           size_type;
    typedef ptrdiff_t                        difference_type;
    typedef T*                               iterator;
    typedef const T*                         const_iterator;

    vector();
    explicit vector(size_type n);
    vector(size_type n, const T& value);
    vector(const vector& x);
    ~vector();

    vector& operator=(const vector&);

    iterator                begin()        FATHOM_MODELLED_NOEXCEPT;
    const_iterator          begin()  const FATHOM_MODELLED_NOEXCEPT;
    iterator                end()          FATHOM_MODELLED_NOEXCEPT;
    const_iterator          end()    const FATHOM_MODELLED_NOEXCEPT;

    size_type size()     const FATHOM_MODELLED_NOEXCEPT;
    size_type max_size() const FATHOM_MODELLED_NOEXCEPT;
    size_type capacity() const FATHOM_MODELLED_NOEXCEPT;
    bool      empty()    const FATHOM_MODELLED_NOEXCEPT;
    void      clear()    FATHOM_MODELLED_NOEXCEPT;
    void      reserve(size_type);
    void      resize(size_type);
    void      resize(size_type, const T&);

    reference       operator[](size_type);
    const_reference operator[](size_type) const;
    reference       at(size_type);
    const_reference at(size_type) const;
    reference       front();
    const_reference front() const;
    reference       back();
    const_reference back() const;

    void      push_back(const T&);
    iterator  insert(const_iterator position, const T& val);
    iterator  insert(const_iterator position, size_type count, const T& val);
    iterator  erase(const_iterator position);
    iterator  erase(const_iterator first, const_iterator last);
    void      swap(vector&);

#ifdef FATHOM_MODELLED_CXX11
    vector(vector&& x) FATHOM_MODELLED_NOEXCEPT;
    vector(std::initializer_list<T> init);
    vector& operator=(vector&&) FATHOM_MODELLED_NOEXCEPT;
    vector& operator=(std::initializer_list<T>);
    const_iterator          cbegin() const FATHOM_MODELLED_NOEXCEPT;
    const_iterator          cend()   const FATHOM_MODELLED_NOEXCEPT;
    void      shrink_to_fit();
    void      push_back(T&&);
    template <class... Args> reference emplace_back(Args&&...);
#endif
};

template <class T, class Alloc> bool operator==(const vector<T,Alloc>&, const vector<T,Alloc>&);
template <class T, class Alloc> bool operator!=(const vector<T,Alloc>&, const vector<T,Alloc>&);
template <class T, class Alloc> bool operator< (const vector<T,Alloc>&, const vector<T,Alloc>&);

/* ---------- <array> ---------- */
#ifdef FATHOM_MODELLED_CXX11
template <class T, size_t N>
struct array {
    T elems[N];
    T*       begin()        FATHOM_MODELLED_NOEXCEPT;
    const T* begin()  const FATHOM_MODELLED_NOEXCEPT;
    T*       end()          FATHOM_MODELLED_NOEXCEPT;
    const T* end()    const FATHOM_MODELLED_NOEXCEPT;
    size_t   size()  const FATHOM_MODELLED_NOEXCEPT;
    bool     empty() const FATHOM_MODELLED_NOEXCEPT;
    T&       operator[](size_t);
    const T& operator[](size_t) const;
    T&       at(size_t);
    const T& at(size_t) const;
    T&       front();
    T&       back();
    void     fill(const T&);
    void     swap(array&);
};
template <class T, size_t N> bool operator==(const array<T,N>&, const array<T,N>&);
#endif /* FATHOM_MODELLED_CXX11 */

/* ---------- <deque> / <list> ---------- */
template <class T, class Allocator = void> class deque { public: T& at(size_t); const T& at(size_t) const; void push_back(const T&); void push_front(const T&); void pop_back(); void pop_front(); size_t size() const; bool empty() const; };
template <class T, class Allocator = void> class list  { public: void push_back(const T&); void push_front(const T&); void pop_back(); void pop_front(); size_t size() const; bool empty() const; };

/* ---------- <forward_list> (C++11) ---------- */
#ifdef FATHOM_MODELLED_CXX11
template <class T, class Allocator = void> class forward_list { public: void push_front(const T&); void pop_front(); size_t size() const; bool empty() const; };
#endif /* FATHOM_MODELLED_CXX11 */

/* ---------- <map> ---------- */
template <class Key, class T, class Compare = less<Key>, class Allocator = void>
class map {
public:
    typedef Key                                key_type;
    typedef T                                  mapped_type;
    typedef pair<const Key, T>                 value_type;
    typedef Compare                            key_compare;
    typedef size_t                             size_type;
    /* R618: the modelled container has to expose the iterator types
     * that its own member declarations use. */
    typedef pair<const Key, T>*                iterator;
    typedef const pair<const Key, T>*          const_iterator;

    map();
    map(const Compare& comp);
    template <class InputIt> map(InputIt first, InputIt last);
    ~map();

    map& operator=(const map&);

    iterator               begin();
    iterator               end();
    const_iterator         begin()  const;
    const_iterator         end()    const;

    T&       operator[](const Key&);
    T&       at(const Key&);
    const T& at(const Key&) const;

    typename map::iterator find(const Key&);
    typename map::const_iterator find(const Key&) const;
    size_type count(const Key&) const;
    pair<typename map::iterator, bool> insert(const value_type&);
    typename map::iterator insert(typename map::const_iterator hint, const value_type&);
    typename map::iterator erase(typename map::const_iterator);
    typename map::iterator erase(typename map::const_iterator, typename map::const_iterator);
    size_type erase(const Key&);
    void clear();
    void swap(map&);
    size_type size()  const;
    bool      empty() const;

#ifdef FATHOM_MODELLED_CXX11
    map(std::initializer_list<value_type> init);
    map(map&&) FATHOM_MODELLED_NOEXCEPT;
    map& operator=(map&&) FATHOM_MODELLED_NOEXCEPT;
    map& operator=(std::initializer_list<value_type>);
    T&       operator[](Key&&);
    template <class P> pair<typename map::iterator, bool> insert(P&&);
    template <class... Args> pair<typename map::iterator, bool> emplace(Args&&...);
#endif
};

template <class Key, class T, class Compare, class Alloc>
bool operator==(const map<Key,T,Compare,Alloc>&, const map<Key,T,Compare,Alloc>&);

/* ---------- <unordered_map> (C++11) ---------- */
#ifdef FATHOM_MODELLED_CXX11
template <class Key, class T, class Hash = void, class KeyEqual = void, class Allocator = void>
class unordered_map {
public:
    typedef pair<const Key, T> value_type;
    /* R618: see std::map - the iterator types have to exist. */
    typedef pair<const Key, T>*       iterator;
    typedef const pair<const Key, T>* const_iterator;

    iterator               begin();
    iterator               end();
    const_iterator         begin()  const;
    const_iterator         end()    const;

    T&       operator[](const Key&);
    T&       operator[](Key&&);
    T&       at(const Key&);
    size_t   size() const;
    bool     empty() const;
    void     clear();
    typename unordered_map::iterator find(const Key&);
    pair<typename unordered_map::iterator, bool> insert(const value_type&);
    size_t   erase(const Key&);
};
#endif /* FATHOM_MODELLED_CXX11 */

/* ---------- <set> ---------- */
template <class Key, class Compare = less<Key>, class Allocator = void>
class set {
public:
    typedef Key key_type;
    typedef Compare key_compare;
    typedef size_t size_type;
    /* R618: see std::map - the iterator types have to exist. */
    typedef const Key*       iterator;
    typedef const Key*       const_iterator;

    set();
    set(const Compare& comp);
    template <class InputIt> set(InputIt first, InputIt last);
    ~set();

    set& operator=(const set&);

    iterator               begin();
    iterator               end();
    const_iterator         begin()  const;
    const_iterator         end()    const;

    size_type size() const;
    bool   empty() const;
    void   clear();
    typename set::iterator find(const Key&);
    typename set::const_iterator find(const Key&) const;
    size_type count(const Key&) const;
    pair<typename set::iterator, bool> insert(const Key&);
    typename set::iterator insert(typename set::const_iterator hint, const Key&);
    typename set::iterator erase(typename set::const_iterator);
    size_type erase(const Key&);
    void swap(set&);

#ifdef FATHOM_MODELLED_CXX11
    set(std::initializer_list<Key> init);
    set(set&&) FATHOM_MODELLED_NOEXCEPT;
    set& operator=(set&&) FATHOM_MODELLED_NOEXCEPT;
    set& operator=(std::initializer_list<Key>);
    pair<typename set::iterator, bool> insert(const Key&&);
#endif
};

/* ---------- <unordered_set> (C++11) ---------- */
#ifdef FATHOM_MODELLED_CXX11
template <class Key, class Hash = void, class KeyEqual = void, class Allocator = void>
class unordered_set {
public:
    /* R618: see std::map - the iterator types have to exist. */
    typedef const Key*       iterator;
    typedef const Key*       const_iterator;

    iterator               begin();
    iterator               end();
    const_iterator         begin()  const;
    const_iterator         end()    const;

    size_t size() const;
    bool   empty() const;
    void   clear();
    typename unordered_set::iterator find(const Key&);
    size_t erase(const Key&);
};
#endif /* FATHOM_MODELLED_CXX11 */

/* ---------- <memory> (unique_ptr/shared_ptr/weak_ptr) ---------- */
#ifdef FATHOM_MODELLED_CXX11
/* R618: std::allocator is a very common spelling in user code; the
 * model provides the type aliases the containers use. */
template <class T> class allocator {
public:
    typedef T              value_type;
    typedef T*             pointer;
    typedef const T*       const_pointer;
    typedef T&             reference;
    typedef const T&       const_reference;
    typedef size_t         size_type;
    typedef ptrdiff_t      difference_type;
    allocator();
    template <class U> struct rebind { typedef allocator<U> other; };
};

template <class T> class default_delete { public: void operator()(T*) const; };
template <class T, class D = default_delete<T>>
class unique_ptr {
public:
    typedef T* pointer;
    typedef T   element_type;

    unique_ptr();
    explicit unique_ptr(pointer p);
    unique_ptr(pointer p, const D& d);
    unique_ptr(unique_ptr&& u) noexcept;
    unique_ptr(nullptr_t) noexcept;
    ~unique_ptr();

    unique_ptr& operator=(unique_ptr&& u) noexcept;
    unique_ptr& operator=(nullptr_t) noexcept;
    unique_ptr& operator=(pointer);

    T& operator*()  const;
    T* operator->() const;
    pointer get() const noexcept;
    explicit operator bool() const noexcept;
    pointer release() noexcept;
    void    reset(pointer p = pointer()) noexcept;
    void    swap(unique_ptr& u) noexcept;
};

template <class T, class... Args> unique_ptr<T> make_unique(Args&&...);

template <class T> class shared_ptr {
public:
    typedef T element_type;

    shared_ptr();
    shared_ptr(nullptr_t) noexcept;
    template <class Y> explicit shared_ptr(Y* p);
    shared_ptr(const shared_ptr&);
    shared_ptr(shared_ptr&&) noexcept;
    ~shared_ptr();

    shared_ptr& operator=(const shared_ptr&);
    shared_ptr& operator=(shared_ptr&&) noexcept;
    shared_ptr& operator=(nullptr_t);

    T& operator*()  const;
    T* operator->() const;
    T* get() const noexcept;
    explicit operator bool() const noexcept;
    long use_count() const noexcept;
    bool unique() const noexcept;
    void reset();
    template <class Y> void reset(Y* p);
    void swap(shared_ptr&);
};

template <class T, class... Args> shared_ptr<T> make_shared(Args&&...);

template <class T> class weak_ptr {
public:
    weak_ptr();
    weak_ptr(const shared_ptr<T>&);
    weak_ptr(const weak_ptr&);
    ~weak_ptr();

    weak_ptr& operator=(const shared_ptr<T>&);
    weak_ptr& operator=(const weak_ptr&);

    bool expired() const noexcept;
    long use_count() const noexcept;
    shared_ptr<T> lock() const;
    void reset();
};

template <class T, class U> shared_ptr<T> static_pointer_cast(const shared_ptr<U>&);
template <class T, class U> shared_ptr<T> dynamic_pointer_cast(const shared_ptr<U>&);
template <class T, class U> shared_ptr<T> const_pointer_cast(const shared_ptr<U>&);
#endif /* FATHOM_MODELLED_CXX11 */

/* ---------- <functional> ---------- */
#ifdef FATHOM_MODELLED_CXX11
/* R618: std::function is a partial specialisation of a primary
 * template, and the primary has to be declared first - otherwise Clang
 * rejects the specialisation with "explicit specialization of
 * undeclared template class 'function'". */
template <class Signature> class function;
template <class R, class... Args>
class function<R(Args...)> {
public:
    function();
    function(nullptr_t);
    function(const function&);
    function(function&&) noexcept;
    template <class F> function(F);
    ~function();

    function& operator=(const function&);
    function& operator=(function&&);
    function& operator=(nullptr_t);
    function& operator=(R (*)(Args...));

    R operator()(Args... args) const;
    explicit operator bool() const noexcept;
};
#endif /* FATHOM_MODELLED_CXX11 */

/* ---------- <functional> (C++14: deduced return types) ---------- */
#ifdef FATHOM_MODELLED_CXX14
template <class F, class... Args>
auto bind(F&& f, Args&&... args);

template <class Fn, class... Args>
auto invoke(Fn&& fn, Args&&... args);
#endif /* FATHOM_MODELLED_CXX14 */

/* ---------- <algorithm> ---------- */
template <class ForwardIt, class T>
ForwardIt find(ForwardIt first, ForwardIt last, const T& value);

template <class ForwardIt, class UnaryPredicate>
ForwardIt find_if(ForwardIt first, ForwardIt last, UnaryPredicate p);

template <class ForwardIt, class UnaryPredicate>
ForwardIt find_if_not(ForwardIt first, ForwardIt last, UnaryPredicate p);

template <class RandomIt>
void sort(RandomIt first, RandomIt last);

template <class RandomIt, class Compare>
void sort(RandomIt first, RandomIt last, Compare comp);

template <class RandomIt>
void stable_sort(RandomIt first, RandomIt last);

template <class RandomIt, class Compare>
void stable_sort(RandomIt first, RandomIt last, Compare comp);

template <class InputIt, class UnaryFunction>
UnaryFunction for_each(InputIt first, InputIt last, UnaryFunction f);

template <class InputIt, class T, class BinaryOperation>
T accumulate(InputIt first, InputIt last, T init, BinaryOperation op);

template <class InputIt, class T>
T accumulate(InputIt first, InputIt last, T init);

template <class Container>
void sort(typename Container::iterator first, typename Container::iterator last);

template <class InputIt1, class InputIt2, class OutputIt>
OutputIt set_intersection(InputIt1 first1, InputIt1 last1, InputIt2 first2, InputIt2 last2, OutputIt d_first);

/* ---------- <numeric> ---------- */
template <class ForwardIt, class T>
ForwardIt remove(ForwardIt first, ForwardIt last, const T& value);
template <class ForwardIt, class UnaryPredicate>
ForwardIt remove_if(ForwardIt first, ForwardIt last, UnaryPredicate p);
template <class InputIt, class OutputIt, class UnaryPredicate>
OutputIt copy_if(InputIt first, InputIt last, OutputIt d_first, UnaryPredicate pred);
template <class InputIt, class OutputIt, class T>
OutputIt replace_copy(InputIt first, InputIt last, OutputIt d_first, const T& old_value, const T& new_value);
template <class ForwardIt, class T>
void replace(ForwardIt first, ForwardIt last, const T& old_value, const T& new_value);

/* ---------- <tuple> ---------- */
#ifdef FATHOM_MODELLED_CXX11
template <class... Types>
class tuple {
public:
    tuple();
    tuple(const tuple&);
    tuple& operator=(const tuple&);
};

/* R618: std::get names the I-th element type through
 * std::tuple_element, so both the helper that walks the parameter
 * pack and the tuple_element specialisation have to be visible before
 * std::get is declared. */
template <size_t I, class... Types>
struct nth_type { typedef void type; };
template <class T, class... Rest>
struct nth_type<0, T, Rest...> { typedef T type; };
template <size_t I, class T, class... Rest>
struct nth_type<I, T, Rest...> { typedef typename nth_type<I-1, Rest...>::type type; };

template <size_t I, class T> struct tuple_element;
template <size_t I, class... Types>
struct tuple_element<I, tuple<Types...> > { typedef typename nth_type<I, Types...>::type type; };

template <class T> struct tuple_size;
template <class... Types>
struct tuple_size<tuple<Types...> > { static const size_t value = sizeof...(Types); };

template <class... Types>
tuple<Types...> make_tuple(const Types&... args);
template <size_t I, class... Types>
typename tuple_element<I, tuple<Types...> >::type& get(tuple<Types...>& t);
template <size_t I, class... Types>
const typename tuple_element<I, tuple<Types...> >::type& get(const tuple<Types...>& t);
#endif /* FATHOM_MODELLED_CXX11 */

/* ---------- <variant> (C++17) ---------- */
#ifdef FATHOM_MODELLED_CXX17
class bad_variant_access : public exception { public: const char* what() const noexcept; };
/* R618: std::variant was only declared, so every use of it failed with
 * "implicit instantiation of undefined template". */
template <class... Types> class variant {
public:
    variant();
    template <class T> variant(T&& value);
    ~variant();
    size_t index() const;
};
size_t variant_npos = static_cast<size_t>(-1);
#endif /* FATHOM_MODELLED_CXX17 */

/* ---------- <optional> (C++17) ---------- */
#ifdef FATHOM_MODELLED_CXX17
class bad_optional_access : public exception { public: const char* what() const noexcept; };

/* R618: std::nullopt_t was used by std::optional but never declared. */
struct nullopt_t { explicit nullopt_t() = default; };
constexpr nullopt_t nullopt{};

template <class T> class optional {
public:
    optional();
    optional(nullopt_t);
    optional(const T&);
    optional(T&&);
    ~optional();

    T*       operator->();
    const T* operator->() const;
    T&       operator*();
    const T& operator*() const;
    explicit operator bool() const noexcept;
    bool     has_value() const noexcept;
    T&       value();
    const T& value() const;
    T        value_or(const T&) const;
    void     reset();
    template <class... Args> void emplace(Args&&...);
};
#endif /* FATHOM_MODELLED_CXX17 */

/* ---------- <any> (C++17) ---------- */
#ifdef FATHOM_MODELLED_CXX17
class bad_any_cast : public exception { public: const char* what() const noexcept; };
class any {
public:
    any();
    any(const any&);
    any(any&&) noexcept;
    template <class T> any(T&&);
    ~any();
    any& operator=(const any&);
    any& operator=(any&&);
    template <class T> any& operator=(T&&);
    bool has_value() const noexcept;
    void reset();
    void swap(any&);
};
template <class T> T any_cast(const any&);
template <class T> T any_cast(any&);
#endif /* FATHOM_MODELLED_CXX17 */

/* ---------- <ratio> ---------- */
#ifdef FATHOM_MODELLED_CXX11
template <intmax_t Num, intmax_t Denom = 1>
struct ratio {
    typedef ratio<Num, Denom> type;
    static const intmax_t num = Num;
    static const intmax_t den = Denom;
};
#endif /* FATHOM_MODELLED_CXX11 */

/* ---------- <chrono> ---------- */
#ifdef FATHOM_MODELLED_CXX11
namespace chrono {
    typedef long long rep;

    /* R618: std::chrono::duration is a class template - the model had
     * it as a plain class, so `duration<rep, ratio<1, 1> >` did not
     * name a type. */
    template <class Rep, class Period = ratio<1> >
    class duration {
    public:
        typedef Rep    rep;
        typedef Period period;
        duration();
        explicit duration(const Rep& r);
        Rep count() const;
        duration& operator+=(const duration&);
        duration& operator-=(const duration&);
    };

    typedef duration<rep, ratio<1, 1> >        seconds;
    typedef duration<rep, ratio<1, 1000> >     milliseconds;
    typedef duration<rep, ratio<1, 1000000> >  microseconds;
    typedef duration<rep, ratio<60, 1> >       minutes;
    typedef duration<rep, ratio<3600> >       hours;

    /* R618: std::chrono::time_point is a class template as well - the
     * model had it as a plain class referring to the (now templated)
     * std::chrono::duration. */
    template <class Duration = duration<long long> >
    class time_point {
    public:
        typedef Duration duration;
        time_point();
        explicit time_point(const Duration& d);
        Duration since_epoch() const;
    };
    class system_clock { public: static time_point<> now(); };
    class steady_clock { public: static time_point<> now(); };
    class high_resolution_clock { public: static time_point<> now(); };
}
template <class Rep1, class Period1, class Rep2, class Period2>
typename chrono::duration<typename std::common_type<Rep1, Rep2>::type,
                          typename std::ratio<Period1::num * Period2::den,
                                              Period1::den * Period2::num>::type>
operator+(const chrono::duration<Rep1,Period1>&, const chrono::duration<Rep2,Period2>&);
#endif /* FATHOM_MODELLED_CXX11 */

/* ---------- <thread> ---------- */
#ifdef FATHOM_MODELLED_CXX11
class thread {
public:
    thread();
    template <class F, class... Args> explicit thread(F&& f, Args&&... args);
    ~thread();
    thread(const thread&) = delete;
    thread& operator=(const thread&) = delete;
    thread(thread&&) noexcept;
    thread& operator=(thread&&);
    bool joinable() const noexcept;
    void join();
    void detach();
    void swap(thread&);
    static unsigned hardware_concurrency() noexcept;
};
void sleep_for(const chrono::duration<long long, ratio<1, 1000> >& rel_time);
#endif /* FATHOM_MODELLED_CXX11 */

/* ---------- <mutex> ---------- */
#ifdef FATHOM_MODELLED_CXX11
class mutex {
public:
    mutex();
    ~mutex();
    mutex(const mutex&) = delete;
    mutex& operator=(const mutex&) = delete;
    void lock();
    void unlock();
    bool try_lock();
};
class recursive_mutex { public: void lock(); void unlock(); bool try_lock(); };
class timed_mutex { public: void lock(); void unlock(); bool try_lock(); bool try_lock_for(const chrono::duration<long long, ratio<1, 1000000> >&); };
template <class M>
class lock_guard {
public:
    explicit lock_guard(M& m);
    ~lock_guard();
    lock_guard(const lock_guard&) = delete;
    lock_guard& operator=(const lock_guard&) = delete;
};
class once_flag { public: once_flag(); once_flag(const once_flag&) = delete; };
template <class Callable, class... Args>
void call_once(once_flag& flag, Callable&& f, Args&&... args);

/* ---------- <unique_lock> ---------- */
/* R618: std::unique_lock has to be declared before
 * std::condition_variable, whose member functions take a
 * `unique_lock<mutex>&`. */
template <class M>
class unique_lock {
public:
    unique_lock();
    unique_lock(M& m);
    ~unique_lock();
    void lock();
    void unlock();
    bool owns_lock() const noexcept;
    explicit operator bool() const noexcept;
};
#endif /* FATHOM_MODELLED_CXX11 */

/* ---------- <condition_variable> ---------- */
#ifdef FATHOM_MODELLED_CXX11
class condition_variable {
public:
    condition_variable();
    ~condition_variable();
    void notify_one();
    void notify_all();
    void wait(unique_lock<mutex>& lock);
    template <class Predicate> void wait(unique_lock<mutex>& lock, Predicate pred);
};
#endif /* FATHOM_MODELLED_CXX11 */

/* ---------- <iostream> (modelled - no actual streams emitted) ---------- */
/* R618: the stream classes are C++98 types and have to stay visible in
 * every C++ mode. */
class ios_base {
public:
    typedef unsigned int fmtflags;
    typedef unsigned int iostate;
    static const fmtflags boolalpha = 1L<<0;
    static const fmtflags dec       = 1L<<1;
    static const fmtflags hex       = 1L<<2;
    static const fmtflags oct       = 1L<<3;
    static const fmtflags fixed     = 1L<<4;
    static const fmtflags scientific= 1L<<5;
    static const fmtflags left      = 1L<<6;
    static const fmtflags right     = 1L<<7;
    static const fmtflags internal  = 1L<<8;
    static const iostate goodbit   = 0;
    static const iostate eofbit    = 1;
    static const iostate failbit   = 2;
    static const iostate badbit    = 4;
    class failure : public exception {
    public:
        explicit failure(const string&);
        explicit failure(const string&, const exception&);
    };
};
template <class CharT, class Traits = void>
class basic_ostream : virtual public ios_base {
public:
    typedef CharT char_type;
    basic_ostream& operator<<(bool);
    basic_ostream& operator<<(short);
    basic_ostream& operator<<(unsigned short);
    basic_ostream& operator<<(int);
    basic_ostream& operator<<(unsigned int);
    basic_ostream& operator<<(long);
    basic_ostream& operator<<(unsigned long);
#ifdef FATHOM_MODELLED_CXX11
    basic_ostream& operator<<(long long);
    basic_ostream& operator<<(unsigned long long);
#endif
    basic_ostream& operator<<(double);
    basic_ostream& operator<<(float);
    basic_ostream& operator<<(const void*);
    basic_ostream& operator<<(const CharT*);
    basic_ostream& operator<<(const basic_string<char_type, Traits>&);
    basic_ostream& operator<<(basic_ostream<char_type,Traits>& (*)(basic_ostream<char_type,Traits>&));
    basic_ostream& put(char_type);
    basic_ostream& write(const char_type*, size_t);
    basic_ostream& flush();
};
template <class CharT, class Traits = void>
class basic_istream : virtual public ios_base {
public:
    typedef CharT char_type;
    basic_istream& operator>>(bool&);
    basic_istream& operator>>(short&);
    basic_istream& operator>>(unsigned short&);
    basic_istream& operator>>(int&);
    basic_istream& operator>>(unsigned int&);
    basic_istream& operator>>(long&);
    basic_istream& operator>>(unsigned long&);
#ifdef FATHOM_MODELLED_CXX11
    basic_istream& operator>>(long long&);
    basic_istream& operator>>(unsigned long long&);
#endif
    basic_istream& operator>>(double&);
    basic_istream& operator>>(float&);
    basic_istream& operator>>(string&);
    int get();
    basic_istream& get(char_type&);
    basic_istream& getline(char_type*, size_t);
};
/* R618: std::basic_iostream is the common base of the string / file
 * stream classes; without it std::stringstream has no insertion or
 * extraction operators at all. */
template <class CharT, class Traits = void>
class basic_iostream : virtual public basic_ostream<CharT, Traits>,
                       virtual public basic_istream<CharT, Traits> {
};

typedef basic_ostream<char> ostream;
typedef basic_istream<char> istream;
extern ostream cout;
extern ostream cerr;
extern ostream clog;
extern istream cin;

template <class CharT, class Traits>
basic_ostream<CharT, Traits>& endl(basic_ostream<CharT, Traits>& os);
template <class CharT, class Traits>
basic_ostream<CharT, Traits>& flush(basic_ostream<CharT, Traits>& os);
template <class CharT, class Traits>
basic_istream<CharT, Traits>& ws(basic_istream<CharT, Traits>& is);

/* ---------- <sstream> ---------- */
template <class CharT, class Traits = void, class Allocator = void>
class basic_stringbuf : public ios_base { public: basic_string<CharT, Traits, Allocator> str() const; void str(const basic_string<CharT, Traits, Allocator>&); };
template <class CharT, class Traits = void, class Allocator = void>
class basic_ostringstream : public basic_ostream<CharT, Traits> { public: basic_ostringstream(); basic_ostringstream(const basic_string<CharT, Traits, Allocator>&); basic_string<CharT, Traits, Allocator> str() const; void str(const basic_string<CharT, Traits, Allocator>&); };
template <class CharT, class Traits = void, class Allocator = void>
class basic_istringstream : public basic_istream<CharT, Traits> { public: basic_istringstream(); basic_istringstream(const basic_string<CharT, Traits, Allocator>&); basic_string<CharT, Traits, Allocator> str() const; void str(const basic_string<CharT, Traits, Allocator>&); };
/* R618: std::basic_stringstream was missing - only the
 * std::stringstream typedef existed, so the typedef had no template
 * to name. */
template <class CharT, class Traits = void, class Allocator = void>
class basic_stringstream : public basic_iostream<CharT, Traits> { public: basic_stringstream(); basic_stringstream(const basic_string<CharT, Traits, Allocator>&); basic_string<CharT, Traits, Allocator> str() const; void str(const basic_string<CharT, Traits, Allocator>&); };
typedef basic_stringstream<char>  stringstream;
typedef basic_ostringstream<char> ostringstream;
typedef basic_istringstream<char> istringstream;

/* ---------- <fstream> ---------- */
template <class CharT, class Traits = void>
class basic_filebuf : public ios_base { public: typedef CharT char_type; basic_filebuf(); bool is_open() const; basic_filebuf* open(const char_type*, ios_base::iostate); basic_filebuf* close(); };
template <class CharT, class Traits = void>
class basic_ifstream : public basic_istream<CharT, Traits> { public: basic_ifstream(); basic_ifstream(const char*); bool is_open() const; void open(const char*); void close(); };
template <class CharT, class Traits = void>
class basic_ofstream : public basic_ostream<CharT, Traits> { public: basic_ofstream(); basic_ofstream(const char*); bool is_open() const; void open(const char*); void close(); };
typedef basic_ifstream<char> ifstream;
typedef basic_ofstream<char> ofstream;

/* ---------- <typeinfo> ---------- */
class type_info {
public:
    virtual ~type_info();
    virtual const char* name() const;
    virtual bool operator==(const type_info&) const;
    virtual bool operator!=(const type_info&) const;
    size_t hash_code() const;
};

/* ---------- <compare> (C++20) ---------- */
#ifdef FATHOM_MODELLED_CXX20
class strong_ordering {
    int v;
public:
    strong_ordering() : v(0) {}
    explicit strong_ordering(int x) : v(x) {}
    int value() const { return v; }
    /* R618: C++20 rewrites `a < b` into `(a <=> b) < 0`, so a
     * comparison-category type has to be comparable with the integer
     * literal 0.  The implicit conversion to int is what makes the
     * rewrite work against the modelled type. */
    operator int() const { return v; }
    bool operator==(const strong_ordering&) const;
    bool operator!=(const strong_ordering&) const;
    bool operator<(const strong_ordering&) const;
    bool operator<=(const strong_ordering&) const;
    bool operator>(const strong_ordering&) const;
    bool operator>=(const strong_ordering&) const;
};
class weak_ordering {
    int v;
public:
    weak_ordering() : v(0) {}
    explicit weak_ordering(int x) : v(x) {}
    int value() const { return v; }
    operator int() const { return v; }
    bool operator==(const weak_ordering&) const;
    bool operator!=(const weak_ordering&) const;
    bool operator<(const weak_ordering&) const;
    bool operator<=(const weak_ordering&) const;
    bool operator>(const weak_ordering&) const;
    bool operator>=(const weak_ordering&) const;
};
class partial_ordering {
    int v;
public:
    partial_ordering() : v(0) {}
    explicit partial_ordering(int x) : v(x) {}
    int value() const { return v; }
    operator int() const { return v; }
    bool operator==(const partial_ordering&) const;
    bool operator!=(const partial_ordering&) const;
    bool operator<(const partial_ordering&) const;
    bool operator<=(const partial_ordering&) const;
    bool operator>(const partial_ordering&) const;
    bool operator>=(const partial_ordering&) const;
};
#endif /* FATHOM_MODELLED_CXX20 */

/* ---------- <concepts> (C++20) ---------- */
#ifdef FATHOM_MODELLED_CXX20
template <class T> struct is_integral       { static constexpr bool value = false; };
template <> struct is_integral<bool>               { static constexpr bool value = true; };
template <> struct is_integral<char>               { static constexpr bool value = true; };
template <> struct is_integral<signed char>        { static constexpr bool value = true; };
template <> struct is_integral<unsigned char>      { static constexpr bool value = true; };
template <> struct is_integral<short>              { static constexpr bool value = true; };
template <> struct is_integral<unsigned short>     { static constexpr bool value = true; };
template <> struct is_integral<int>                { static constexpr bool value = true; };
template <> struct is_integral<unsigned int>       { static constexpr bool value = true; };
template <> struct is_integral<long>               { static constexpr bool value = true; };
template <> struct is_integral<unsigned long>      { static constexpr bool value = true; };
template <> struct is_integral<long long>          { static constexpr bool value = true; };
template <> struct is_integral<unsigned long long> { static constexpr bool value = true; };

template <class T> struct is_signed   { static constexpr bool value = false; };
template <> struct is_signed<char>           { static constexpr bool value = true; };
template <> struct is_signed<signed char>    { static constexpr bool value = true; };
template <> struct is_signed<short>          { static constexpr bool value = true; };
template <> struct is_signed<int>            { static constexpr bool value = true; };
template <> struct is_signed<long>           { static constexpr bool value = true; };
template <> struct is_signed<long long>      { static constexpr bool value = true; };

template <class T> struct is_unsigned { static constexpr bool value = false; };
template <> struct is_unsigned<unsigned char>      { static constexpr bool value = true; };
template <> struct is_unsigned<unsigned short>     { static constexpr bool value = true; };
template <> struct is_unsigned<unsigned int>       { static constexpr bool value = true; };
template <> struct is_unsigned<unsigned long>      { static constexpr bool value = true; };
template <> struct is_unsigned<unsigned long long> { static constexpr bool value = true; };

template <class T> struct is_floating_point { static constexpr bool value = false; };
template <> struct is_floating_point<float>       { static constexpr bool value = true; };
template <> struct is_floating_point<double>      { static constexpr bool value = true; };
template <> struct is_floating_point<long double> { static constexpr bool value = true; };

template <class T> concept integral =
    is_integral<T>::value;
template <class T> concept signed_integral =
    is_integral<T>::value && is_signed<T>::value;
template <class T> concept unsigned_integral =
    is_integral<T>::value && is_unsigned<T>::value;
template <class T> concept floating_point = is_floating_point<T>::value;
template <class T, class U> concept same_as = is_same<T, U>::value;
template <class From, class To> concept convertible_to = true;
template <class T> concept default_initializable = true;
template <class T> concept movable = true;
template <class T> concept copyable = true;
template <class T> concept swappable = true;
#endif /* FATHOM_MODELLED_CXX20 */

/* ---------- <coroutine> (C++20) ---------- */
#ifdef FATHOM_MODELLED_CXX20
/* R618: Clang looks up std::coroutine_traits by qualified name when a
 * coroutine is defined; without it every coroutine fails with "std::
 * coroutine_traits type was not found; include <coroutine> before
 * defining a coroutine". */
template <class R, class... Args>
struct coroutine_traits {
    typedef R return_type;
    typedef exception_ptr exception_type;
    /* R618: the promise type is what Clang instantiates the
     * coroutine with; without it every `co_return` function is
     * rejected with "has no member named 'promise_type'". */
    typedef typename R::promise_type promise_type;
};

template <class Promise = void> class coroutine_handle {
public:
    coroutine_handle();
    bool done() const noexcept;
    void resume();
    void destroy();
    Promise& promise();
    static coroutine_handle from_promise(Promise&);
    /* R618: Clang rejects every coroutine whose std::coroutine_handle
     * has no from_address ("std::coroutine_handle must have a member
     * named 'from_address'"). */
    static coroutine_handle from_address(void* p);
};

/* R618: std::coroutine_handle<void> is a separate specialisation - it
 * has no promise(), because that would have to form a reference to
 * void. */
template <> class coroutine_handle<void> {
public:
    coroutine_handle();
    bool done() const noexcept;
    void resume();
    void destroy();
    static coroutine_handle from_address(void* p);
};

struct suspend_always {
    bool await_ready() const noexcept;
    /* R618: the promise type of the handle is not known in advance, so
     * await_suspend has to be a template over it - otherwise the
     * coroutine's own coroutine_handle<Promise> does not convert to the
     * modelled coroutine_handle<void>. */
    template <class Promise> void await_suspend(coroutine_handle<Promise>) const noexcept;
    void await_resume() const noexcept;
};
struct suspend_never {
    bool await_ready() const noexcept;
    template <class Promise> void await_suspend(coroutine_handle<Promise>) const noexcept;
    void await_resume() const noexcept;
};
#endif /* FATHOM_MODELLED_CXX20 */

/* ---------- end of std ---------- */
} /* namespace std */

#endif /* __cplusplus */

/* R618: the keyword / capability shims must not leak into the user's
 * translation unit - the modelled header is included into real source. */
#undef FATHOM_MODELLED_NOEXCEPT
#undef FATHOM_MODELLED_CXX11
#undef FATHOM_MODELLED_CXX14
#undef FATHOM_MODELLED_CXX17
#undef FATHOM_MODELLED_CXX20

#endif /* HELLO_SAST_MODELLED_SYSTEM_HEADERS_H */
