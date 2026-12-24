#!/usr/bin/env python3
# Copyright (c) 2026 maijun
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.

"""
Expand `[@misra.foo]` references inside match { ... } bodies into
the literal name list. The Fathom style-rule DSL doesn't allow
@-family references inside match expressions; only sources/sinks
in taint/flow rules accept them.
"""

import re
from pathlib import Path

# Read family definitions first from the file.
PATH = Path("D:/work/workspace/idea/engine/Fathom/fathom-rules/src/main/resources/misra-cpp-2023/misra-cpp-2023-rules.properties")
FAMILIES = {
    "misra.compiler-extensions": [
        "__builtin_ffs", "__builtin_clz", "__builtin_ctz", "__builtin_popcount",
        "__builtin_expect", "__builtin_prefetch", "__builtin_memcpy",
        "__builtin_memset", "__builtin_memmove", "__builtin_strlen",
        "__builtin_strcmp", "__builtin_strcpy", "__builtin_strcat",
        "__attribute__", "__declspec", "__forceinline", "__restrict",
        "__cdecl", "__stdcall", "__fastcall", "__thiscall", "__unaligned",
        "__assume", "__noop", "__pragma",
    ],
    "misra.deprecated-features": [
        "auto_ptr", "random_shuffle", "bind1st", "bind2nd", "ptr_fun",
        "mem_fun", "mem_fun_ref", "unary_function", "binary_function",
        "unary_negate", "binary_negate", "gets", "strtok", "strerror",
    ],
    "misra.short-int-types": [
        "short", "signed short", "short int", "signed short int",
        "unsigned short", "unsigned short int",
        "long", "signed long", "long int", "signed long int",
        "unsigned long", "unsigned long int",
        "long long", "signed long long", "long long int", "signed long long int",
        "unsigned long long", "unsigned long long int",
    ],
    "misra.return-discard-allowed": [
        "getchar", "getopt", "system", "getenv",
    ],
    "misra.terminating-functions": [
        "abort", "exit", "terminate", "_Exit", "quick_exit",
    ],
    "misra.cstdlib-conversion": [
        "atof", "atoi", "atol", "atoll",
    ],
    "misra.cstring-functions": [
        "strcpy", "strncpy", "strcat", "strncat", "strcmp", "strncmp",
        "strchr", "strrchr", "strlen", "strstr", "strtok", "strspn",
        "strcspn", "strpbrk", "wcscpy", "wcsncpy", "wcscat", "wcsncat",
        "wcscmp", "wcsncmp", "wcschr", "wcsrchr", "wcslen", "wcsstr", "wcstok",
    ],
    "misra.dynamic-memory": [
        "new", "delete", "malloc", "calloc", "realloc", "free", "aligned_alloc",
    ],
    "misra.advanced-memory": [
        "std::allocator", "std::allocator_traits", "std::raw_storage_iterator",
    ],
    "misra.stdarg": [
        "va_list", "va_start", "va_arg", "va_end", "va_copy",
    ],
    "misra.signal-functions": [
        "signal", "raise", "sigaction", "sigprocmask", "kill",
        "pthread_sigmask", "sigwait", "sighold", "sigset", "sigignore", "sigpause",
    ],
    "misra.cctype-functions": [
        "isalpha", "isdigit", "isxdigit", "isalnum", "ispunct", "isgraph",
        "isprint", "islower", "isupper", "isspace", "isblank", "iscntrl",
        "isascii", "tolower", "toupper",
    ],
    "misra.cstdio-io": [
        "printf", "fprintf", "sprintf", "snprintf", "vprintf", "vfprintf",
        "vsprintf", "vsnprintf", "scanf", "fscanf", "sscanf", "vscanf",
        "vfscanf", "vsscanf", "wprintf", "fwprintf", "swprintf", "vwprintf",
        "vfwprintf", "vswprintf", "wscanf", "fwscanf", "swscanf", "vwscanf",
        "vfwscanf", "vswscanf", "fopen", "fclose", "freopen", "fread", "fwrite",
        "fgetc", "fgets", "fputc", "fputs", "ungetc", "getc", "getchar",
        "putc", "putchar", "gets", "puts", "feof", "ferror", "clearerr",
        "fflush", "ftell", "fseek", "fgetpos", "fsetpos", "rewind", "perror",
        "tmpfile", "tmpnam", "remove", "rename",
    ],
}


def expand_in_match(match_body: str) -> str:
    """Replace `[@misra.foo]` inside a match body with a literal list."""
    out = []
    i = 0
    while i < len(match_body):
        c = match_body[i]
        if c == '[' and match_body[i:i+2] == '[@':
            # Find closing ']'
            j = match_body.find(']', i)
            if j < 0:
                out.append(c)
                i += 1
                continue
            ref = match_body[i+2:j]
            if ref in FAMILIES:
                members = FAMILIES[ref]
                quoted = '[' + ', '.join(f'"{m}"' for m in members) + ']'
                out.append(quoted)
                i = j + 1
                continue
        out.append(c)
        i += 1
    return ''.join(out)


def fix_file(path: Path) -> None:
    raw = path.read_bytes()
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError:
        text = raw.decode('latin-1', errors='replace')

    # Find every "match { ... }" block and expand [@family] within.
    out = []
    i = 0
    while i < len(text):
        idx = text.find("match {", i)
        if idx < 0:
            out.append(text[i:])
            break
        out.append(text[i:idx])
        # Find matching closing '}'
        depth = 1
        j = idx + len("match {")
        while j < len(text) and depth > 0:
            ch = text[j]
            if ch == '{':
                depth += 1
            elif ch == '}':
                depth -= 1
                if depth == 0:
                    break
            j += 1
        if j >= len(text):
            out.append(text[idx:])
            break
        body = text[idx:j+1]
        # The body is "match { ... }" — find content between { and }
        open_brace = body.index('{')
        close_brace = body.rindex('}')
        inner = body[open_brace+1:close_brace]
        expanded = expand_in_match(inner)
        out.append(body[:open_brace+1] + expanded + body[close_brace:])
        i = j + 1
    path.write_text(''.join(out), encoding='utf-8')


if __name__ == '__main__':
    fix_file(PATH)
    print("expanded family refs in match expressions")
