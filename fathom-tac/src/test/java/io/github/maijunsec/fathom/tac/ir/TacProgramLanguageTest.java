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
package io.github.maijunsec.fathom.tac.ir;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.io.ObjectStreamClass;

import org.junit.jupiter.api.Test;

/**
 * The source language is part of the translation unit's identity: a
 * C program and a C++ program are two different programs even when
 * they share a name.  These tests pin the two properties that make the
 * field usable across a process boundary:
 *
 * <ul>
 *   <li>the serialization form of {@link TacProgram} is stable, so a
 *       cache written by an earlier build still loads after the IR
 *       grew a field;</li>
 *   <li>a program that carries no language at all &mdash; which is what
 *       an older cache artifact deserializes to &mdash; reports C
 *       instead of failing.</li>
 * </ul>
 */
public class TacProgramLanguageTest {

    @Test
    void serialVersionUidIsPinned() {
        ObjectStreamClass desc = ObjectStreamClass.lookup(TacProgram.class);
        assertNotNull(desc, "TacProgram must have a serialization form");
        assertEquals(-6837811231130575197L, desc.getSerialVersionUID(),
                "the serialVersionUID must stay pinned, otherwise every "
                + "field added to the IR invalidates the whole on-disk cache");
    }

    @Test
    void languageDefaultsToC() {
        assertEquals(SourceLanguage.C, new TacProgram().language());
    }

    @Test
    void languageSurvivesSerialization() throws Exception {
        TacProgram program = new TacProgram();
        program.setLanguage(SourceLanguage.CPP);

        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (ObjectOutputStream out = new ObjectOutputStream(bytes)) {
            out.writeObject(program);
        }
        TacProgram restored;
        try (ObjectInputStream in =
                new ObjectInputStream(new ByteArrayInputStream(bytes.toByteArray()))) {
            restored = (TacProgram) in.readObject();
        }
        assertEquals(SourceLanguage.CPP, restored.language());
    }

    /**
     * A cache artifact written before the language field existed
     * deserializes with a null there, because Java does not run field
     * initializers on the deserialization path.  The accessor has to
     * answer C for it.
     */
    @Test
    void missingLanguageReadsAsC() throws Exception {
        TacProgram program = new TacProgram();
        program.setLanguage(SourceLanguage.CPP);

        java.lang.reflect.Field field = TacProgram.class.getDeclaredField("language");
        field.setAccessible(true);
        field.set(program, null);

        assertEquals(SourceLanguage.C, program.language(),
                "a program without a language must read as C, not null");
    }
}
