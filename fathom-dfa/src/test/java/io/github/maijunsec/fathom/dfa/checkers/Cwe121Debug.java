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
package io.github.maijunsec.fathom.dfa.checkers;

import java.lang.reflect.Method;
import java.lang.reflect.RecordComponent;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;

import io.github.maijunsec.fathom.dfa.checkers.juliet.JulietSupport;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;

/** Dumps the exact TAC shape of the Juliet CWE-121 struct-overrun testcase. */
public final class Cwe121Debug {
    private static final Path TEST_FILE = Path.of(
            "D:\\work\\tools\\testcase\\Juliet_Test_Suite_v1.3_for_C_Cpp-master\\C\\testcases\\CWE121_Stack_Based_Buffer_Overflow\\s01\\CWE121_Stack_Based_Buffer_Overflow__char_type_overrun_memcpy_01.c");
    private static final Set<String> MEMORY_CALLS = Set.of(
            "memcpy", "memmove", "strcpy", "strncpy", "strcat");

    private Cwe121Debug() {}

    public static void main(String[] args) throws Exception {
        String source = Files.readString(TEST_FILE);
        String withHeader = JulietSupport.withHeader(source, "test.c");
        TacProgram program = new TacBuilder().build(TacDemo.parse(withHeader));

        System.out.println("SOURCE: " + TEST_FILE);
        System.out.println("=== FUNCTIONS ===");
        for (TacFunction function : program.functions()) {
            System.out.println("  " + function.name());
        }

        dumpRequiredFunction(program, "CWE121_Stack_Based_Buffer_Overflow__char_type_overrun_memcpy_01_bad");
        dumpRequiredFunction(program, "good1");
        dumpRequiredFunction(program, "CWE121_Stack_Based_Buffer_Overflow__char_type_overrun_memcpy_01_good");
    }

    private static void dumpRequiredFunction(TacProgram program, String name) throws Exception {
        TacFunction function = program.functions().stream()
                .filter(candidate -> candidate.name().equals(name))
                .findFirst()
                .orElseThrow(() -> new IllegalStateException("Function not found: " + name));
        dumpFunction(function);
    }

    private static void dumpFunction(TacFunction function) throws Exception {
        Object sizeSummary = newBufferSizeSummary(function);

        System.out.println();
        System.out.println("=== FUNCTION " + function.name() + " ===");
        System.out.println("returnType=" + describeType(function.returnType()));
        if (function.parameters().isEmpty()) {
            System.out.println("parameters=[]");
        } else {
            for (int i = 0; i < function.parameters().size(); i++) {
                printOperand("parameter[" + i + "]", function.parameters().get(i));
            }
        }

        for (TacBasicBlock block : function.blocks()) {
            System.out.println("BLOCK " + block.label()
                    + " predecessors=" + block.predecessors()
                    + " successors=" + block.successors());
            List<TacInstruction> instructions = block.instructions();
            for (int i = 0; i < instructions.size(); i++) {
                TacInstruction instruction = instructions.get(i);
                System.out.printf("  %02d %-16s %s%n",
                        i, instruction.getClass().getSimpleName(), instruction);
                dumpTacVars(instruction, "instruction", "      ");
                if (instruction instanceof TacInstruction.Call call) {
                    dumpMemoryCall(sizeSummary, call);
                }
            }
        }
    }

    private static void dumpMemoryCall(Object sizeSummary, TacInstruction.Call call)
            throws Exception {
        String callee = calleeName(call.function());
        if (!MEMORY_CALLS.contains(callee)) return;

        System.out.println("      MEMORY_CALL callee=" + callee);
        printOperand("callee", call.function());
        if (call.target() != null) printOperand("target", call.target());
        for (int i = 0; i < call.arguments().size(); i++) {
            printOperand("arg[" + i + "]", call.arguments().get(i));
        }
        if (!call.arguments().isEmpty()) {
            long bound = bufferSizeOf(sizeSummary, call.arguments().get(0));
            System.out.println("        BufferSizeSummary.sizeOf(arg[0])=" + bound);
        }
        if (call.arguments().size() >= 3) {
            TacOperand size = call.arguments().get(2);
            System.out.println("        memcpy-size(arg[2]) value=" + size
                    + " operandClass=" + size.getClass().getSimpleName()
                    + " type=" + describeType(size.type()));
        }
    }

    private static void printOperand(String label, TacOperand operand) {
        String kind = operand instanceof TacOperand.TacVar ? "TacVar" : "TacConst";
        System.out.println("        " + label + "=" + operand
                + " kind=" + kind + " type=" + describeType(operand.type()));
    }

    /** Recursively prints every TacVar record component used by an instruction. */
    private static void dumpTacVars(Object value, String path, String indent) throws Exception {
        if (value == null) return;
        if (value instanceof TacOperand.TacVar variable) {
            System.out.println(indent + "TacVar " + path + "=" + variable
                    + " type=" + describeType(variable.type()));
            return;
        }
        if (value instanceof Iterable<?> iterable) {
            int index = 0;
            for (Object element : iterable) {
                dumpTacVars(element, path + "[" + index++ + "]", indent);
            }
            return;
        }
        Class<?> type = value.getClass();
        if (!type.isRecord() || value instanceof TacOperand.TacConst) return;
        for (RecordComponent component : type.getRecordComponents()) {
            Object componentValue = component.getAccessor().invoke(value);
            dumpTacVars(componentValue, path + "." + component.getName(), indent);
        }
    }

    private static String describeType(io.github.maijunsec.fathom.tac.ir.TacType type) {
        if (type == null) return "null";
        return type + " {class=" + type.getClass().getSimpleName()
                + ", sizeBytes=" + type.sizeBytes() + "}";
    }

    private static String calleeName(TacOperand callee) {
        if (callee instanceof TacOperand.TacConst constant
                && constant.value() instanceof String name) {
            return name;
        }
        if (callee instanceof TacOperand.TacVar variable) {
            String name = variable.name();
            int underscore = name.lastIndexOf('_');
            if (underscore > 0) {
                String suffix = name.substring(underscore + 1);
                if (!suffix.isEmpty() && suffix.chars().allMatch(Character::isDigit)) {
                    return name.substring(0, underscore);
                }
            }
            return name;
        }
        return null;
    }

    private static Object newBufferSizeSummary(TacFunction function) throws Exception {
        Class<?> summaryClass = Class.forName("io.github.maijunsec.fathom.dfa.checkers.memory.BufferSizeResolver");
        Method forFunction = summaryClass.getDeclaredMethod("forFunction", TacFunction.class);
        forFunction.setAccessible(true);
        return forFunction.invoke(null, function);
    }

    private static long bufferSizeOf(Object summary, TacOperand operand) throws Exception {
        Method sizeOf = summary.getClass().getDeclaredMethod("sizeOf", TacOperand.class);
        sizeOf.setAccessible(true);
        return (long) sizeOf.invoke(summary, operand);
    }
}
