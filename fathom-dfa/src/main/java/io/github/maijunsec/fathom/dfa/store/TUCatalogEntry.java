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
package io.github.maijunsec.fathom.dfa.store;

import java.util.Objects;

import io.github.maijunsec.fathom.tac.ir.TacProgram;

/**
 * A single translation unit and its on-disk location (when persisted).
 */
public final class TUCatalogEntry {

    private final String sourceFile;
    private final TacProgram program;
    private final java.nio.file.Path serializedPath;
    private final long sizeBytes;
    private final long registeredAtMillis;

    public TUCatalogEntry(String sourceFile, TacProgram program,
                          java.nio.file.Path serializedPath, long sizeBytes) {
        this.sourceFile = Objects.requireNonNull(sourceFile, "sourceFile");
        this.program     = Objects.requireNonNull(program, "program");
        this.serializedPath = serializedPath;
        this.sizeBytes = Math.max(0, sizeBytes);
        this.registeredAtMillis = System.currentTimeMillis();
    }

    public String sourceFile()      { return sourceFile; }
    public TacProgram program()      { return program; }
    public java.nio.file.Path serializedPath() { return serializedPath; }
    public long sizeBytes()          { return sizeBytes; }
    public long registeredAtMillis() { return registeredAtMillis; }
}
