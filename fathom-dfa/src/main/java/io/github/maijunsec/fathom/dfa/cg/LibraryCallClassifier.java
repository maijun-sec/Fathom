/*
 * Copyright (c) 2026 maijun
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */
package io.github.maijunsec.fathom.dfa.cg;

import java.util.Set;
import java.util.HashSet;

/**
 * R87B: a small classifier that recognises well-known C / C++
 * standard library functions so the call graph can mark them
 * {@link CallSite.Kind#LIBRARY} and exclude them from the
 * dataflow worklist.
 *
 * <h3>Why this matters</h3>
 *
 * <p>The IR lowers every call to a {@code Call} / {@code Invoke} /
 * {@code VariadicCall} instruction. For an unmodelled function
 * ({@code printf}, {@code fopen}, {@code malloc}, …) the original
 * source is not in the store, so the call-graph builder currently
 * emits a phantom "indirect" call target. That target shows up in
 * the worklist and gets analysed pointlessly, and it pollutes the
 * reverse-calls map with thousands of never-resolvable edges.</p>
 *
 * <p>Marking these calls as {@code LIBRARY} (1) shrinks the
 * worklist, (2) lets checkers pattern-match on known sinks without
 * false positives from the indirect family, and (3) makes
 * {@code GlobalCallGraph.stats()} report something meaningful
 * (e.g. "12000 calls, 4500 to library").</p>
 *
 * <h3>Coverage</h3>
 *
 * <p>The default set is the C89 / C99 / POSIX-1 + C++17 standard
 * library surface that the Juliet 1.3 corpus actually calls. New
 * entries can be added at runtime via
 * {@link #addToLibrarySet(String)}; the static factory
 * {@link #standardSet()} returns the baseline.</p>
 */
public final class LibraryCallClassifier {

    private static final Set<String> STANDARD = new HashSet<>(java.util.Arrays.asList(
            // C stdio
            "printf", "fprintf", "sprintf", "snprintf", "vprintf", "vfprintf", "vsprintf", "vsnprintf",
            "scanf", "fscanf", "sscanf", "vscanf", "vfscanf", "vsscanf",
            "fopen", "freopen", "fclose", "fflush", "fread", "fwrite", "fgetc", "fgets", "fputc", "fputs",
            "getc", "getchar", "gets", "putc", "putchar", "puts", "ungetc", "fseek", "ftell", "rewind",
            "fsetpos", "fgetpos", "feof", "ferror", "clearerr", "perror", "tmpfile", "tmpnam",
            // C stdlib
            "malloc", "calloc", "realloc", "free", "aligned_alloc",
            "exit", "_exit", "atexit", "abort", "system",
            "atoi", "atol", "atoll", "strtol", "strtoll", "strtoul", "strtoull", "strtof", "strtod", "strtold",
            "abs", "labs", "llabs", "div", "ldiv", "lldiv",
            "rand", "srand", "getenv", "setenv", "unsetenv",
            "bsearch", "qsort",
            // C string
            "strlen", "strcpy", "strncpy", "strcat", "strncat", "strcmp", "strncmp", "strcoll", "strxfrm",
            "strchr", "strrchr", "strstr", "strpbrk", "strspn", "strcspn", "strtok", "strerror",
            "memcpy", "memmove", "memset", "memcmp", "memchr",
            // C math
            "sin", "cos", "tan", "asin", "acos", "atan", "atan2", "sinh", "cosh", "tanh",
            "exp", "log", "log10", "pow", "sqrt", "ceil", "floor", "fabs", "fmod",
            // C time
            "time", "clock", "difftime", "mktime", "asctime", "ctime", "gmtime", "localtime", "strftime",
            // POSIX file / process
            "open", "close", "read", "write", "lseek", "stat", "fstat", "lstat",
            "unlink", "rename", "mkdir", "rmdir", "chdir", "getcwd", "opendir", "readdir", "closedir",
            "fork", "execve", "execvp", "execv", "execl", "execlp", "wait", "waitpid",
            "pipe", "dup", "dup2", "access", "chmod", "chown", "umask",
            "socket", "bind", "listen", "accept", "connect", "send", "recv", "sendto", "recvfrom",
            "shutdown", "setsockopt", "getsockopt", "getpeername", "getsockname", "htons", "htonl", "ntohs", "ntohl",
            "inet_addr", "inet_aton", "inet_ntoa", "inet_pton", "inet_ntop",
            // POSIX string
            "memset", "memcpy", "memmove",
            // Windows / MSVCRT
            "WSAStartup", "WSACleanup", "WSAGetLastError",
            "CreateFileA", "CreateFileW", "WriteFile", "ReadFile", "CloseHandle", "GetLastError",
            "DeleteFileA", "DeleteFileW", "MoveFileA", "MoveFileW",
            // C++ iostream
            "std::cout", "std::cin", "std::cerr", "std::clog", "std::endl", "std::flush",
            // printf-family macros often used as format strings
            "printLine", "printIntLine", "printLongLine", "printUnsignedLine", "printDoubleLine",
            "printFloatLine", "printHexCharLine", "printWcharLine", "printSizeTLine",
            "printStructLine", "printBytesLine", "printIntLine", "globalReturnsTrue", "globalReturnsFalse",
            "internalReturnsTrue", "internalReturnsFalse"
    ));

    private final Set<String> librarySet;

    public LibraryCallClassifier() {
        this(STANDARD);
    }

    public LibraryCallClassifier(Set<String> initial) {
        this.librarySet = new HashSet<>(initial);
    }

    /** Add a name to the runtime library set. Thread-safe enough for
     *  test-only use; the default {@link #standardSet()} instance is
     *  unmodifiable. */
    public void addToLibrarySet(String name) {
        if (name != null && !name.isEmpty()) librarySet.add(name);
    }

    public boolean isLibrary(String name) {
        return name != null && librarySet.contains(name);
    }

    /** Returns an immutable snapshot of the standard library set;
     *  callers can use it for diagnostics. */
    public static java.util.Set<String> standardSet() {
        return java.util.Collections.unmodifiableSet(STANDARD);
    }
}
