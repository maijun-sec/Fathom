"""The MISRA C++:2023 section table.

Every normative section of MISRA C++:2023, with the title the standard
gives it and the category it is classified under.

This table is the authority for which section a Fathom rule covers. The
repository already carried a rule-id mapping file, but its assignment did
not match the standard: `union` pointed at 6.5.1, which is about external
linkage in a header file, while the standard's union rule is 12.3.1. The
table is therefore used directly instead of the mapping file.

The titles were extracted from the standard PDF and reviewed by hand; the
extraction script is `tmp/r270/extract_misra_sections.py`.

MISRA C++:2008 uses the same rule numbers with dashes instead of dots, so
one table covers both editions.
"""

import re

# section -> (title, category)
SECTIONS = {
    '0.0.1': ('A function shall not contain unreachable statements [IEC 61508-7] / C.5.9 [DO-178C] / 6.4.4.3.c [ISO 26262-6] / 9.4', 'Required'),
    '0.0.2': ('Controlling expressions should not be invariant [IEC 61508-7] / C.5.9 [DO-178C] / 6.4.4.3.c [ISO 26262-6] / 9.4.5', 'Advisory'),
    '0.1.1': ('A value should not be unnecessarily written to a local object', 'Advisory'),
    '0.1.2': ('The value returned by a function shall be used', 'Required'),
    '0.2.1': ('Variables with limited visibility should be used at least once', 'Advisory'),
    '0.2.2': ('A named function parameter shall be used at least once', 'Required'),
    '0.2.3': ('Types with limited visibility should be used at least once', 'Advisory'),
    '0.2.4': ('Functions with limited visibility should be used at least once', 'Advisory'),
    '0.3.1': ('Floating-point arithmetic should be used appropriately [ISO/IEC/IEEE 60559]', 'Advisory'),
    '0.3.2': ("A function call shall not violate the function's preconditions", 'Required'),
    '4.1.1': ('A program shall conform to ISO/IEC 14882:2017 (C++17) [defns.well.formed] [intro.compliance] [MISRA Guidelines] / Table 3 [IEC 61508-7] / Table C.1 [ISO 26262-6] / Table 1', 'Required'),
    '4.1.2': ('Deprecated features should not be used [depr]', 'Advisory'),
    '4.1.3': ('There shall be no occurrence of undefined or critical unspecified behaviour [intro.abstract]', 'Required'),
    '4.6.1': ('Operations on a memory location shall be sequenced appropriately [intro.execution] Undefined 17', 'Required'),
    '5.0.1': ('Trigraph-like sequences should not be used', 'Advisory'),
    '5.7.1': ('The character sequence /* shall not be used within a C-style comment', 'Required'),
    '5.7.2': ('Sections of code should not be "commented out"', 'Advisory'),
    '5.7.3': ('Line-splicing shall not be used in // comments [lex.phases] Undefined 1', 'Required'),
    '5.10.1': ('User-defined identifiers shall have an appropriate form [macro.names] Undefined 2 [lex.name] NDR 3 [lex.key] [extern.types] [usrlit.suffix] [namespace.std] Undefined 1 [namespace.posix] Undefined 1', 'Required'),
    '5.13.1': ('Within character literals and non raw-string literals, \\ shall only be used to form a defined escape sequence or universal character name [lex.ccon] Implementation 7, 9 [lex.string] / 15', 'Required'),
    '5.13.2': ('Octal escape sequences, hexadecimal escape sequences and universal character names shall be terminated [lex.charset] [lex.icon] Implementation 2, 3', 'Required'),
    '5.13.3': ('Octal constants shall not be used', 'Required'),
    '5.13.4': ('Unsigned integer literals shall be appropriately suffixed [lex.icon]', 'Required'),
    '5.13.5': ('The lowercase form of L shall not be used as the first character in a literal suffix', 'Required'),
    '5.13.6': ('An integer-literal of type long long shall not use a single L or l in any suffix [lex.icon]', 'Required'),
    '5.13.7': ('String literals with different encoding prefixes shall not be concatenated [lex.string] Implementation 13', 'Required'),
    '6.0.1': ('Block scope declarations shall not be visually ambiguous', 'Required'),
    '6.0.2': ('When an array with external linkage is declared, its size should be explicitly specified', 'Advisory'),
    '6.0.3': ('The only declarations in the global namespace should be main, namespace declarations and extern "C" declarations', 'Advisory'),
    '6.0.4': ('The identifier main shall not be used for a function other than the global function main [basic.start.main] Implementation 2, 3', 'Required'),
    '6.2.1': ('The one-definition rule shall not be violated [basic.def.odr] Undefined 6.6', 'Required'),
    '6.2.2': ('All declarations of a variable or function shall have the same type [basic.def.odr] NDR 2; Undefined 5 [dcl.link] [over.load] / 2.1 [dcl.attr.noreturn] NDR 1', 'Required'),
    '6.2.3': ('The source code used to implement an entity shall appear only once [basic.def.odr] Undefined 6.6; NDR 4', 'Required'),
    '6.2.4': ('A header file shall not contain definitions of functions or objects that are non-inline and have external linkage [basic.def.odr]', 'Required'),
    '6.4.1': ('A variable declared in an inner scope shall not hide a variable declared in an outer scope', 'Required'),
    '6.4.2': ('Derived classes shall not conceal functions that are inherited from their bases [class.member.lookup] [namespace.udecl] / 4, 15', 'Required'),
    '6.4.3': ('A name that is present in a dependent base shall not be resolved by unqualified lookup [basic.lookup.unqual]', 'Required'),
    '6.5.1': ('A function or object with external linkage should be introduced in a header file [basic.scope.namespace]', 'Advisory'),
    '6.5.2': ('Internal linkage should be specified appropriately', 'Advisory'),
    '6.7.1': ('Local variables shall not have static storage duration [basic.stc.static] [basic.start.dynamic] [basic.start.term]', 'Required'),
    '6.7.2': ('Global variables shall not be used [basic.stc.static] [basic.start.dynamic] [basic.start.term]', 'Required'),
    '6.8.1': ('An object shall not be accessed outside of its lifetime [basic.life] Undefined 5 [class.union]', 'Required'),
    '6.8.2': ('A function must not return a reference or a pointer to a local variable with automatic storage duration', 'Mandatory'),
    '6.8.3': ('An assignment operator shall not assign the address of an object with automatic storage duration to an object with a greater lifetime', 'Required'),
    '6.8.4': ('Member functions returning references to their object should be ref- qualified appropriately [basic.life]', 'Advisory'),
    '6.9.1': ('The same type aliases shall be used in all declarations of the same entity', 'Required'),
    '6.9.2': ('The names of the standard signed integer types and standard unsigned integer types should not be used [basic.fundamental] Implementation 1, 5', 'Advisory'),
    '7.0.1': ('There shall be no conversion from type bool [conv.prom]', 'Required'),
    '7.0.2': ('There shall be no conversion to type bool [conv.integral] [conv.bool]', 'Required'),
    '7.0.3': ('The numerical value of a character shall not be used', 'Required'),
    '7.0.4': ('The operands of bitwise operators and shift operators shall be appropriate [expr.bit.and] [expr.or] [expr.xor] [expr.shift]', 'Required'),
    '7.0.5': ('Integral promotion and the usual arithmetic conversions shall not change the signedness or the type category of an operand [conv.prom] [conv.fpprom] [conv.integral] [conv.double] [conv.fpint] [conv.rank] [expr]', 'Required'),
    '7.0.6': ('Assignment between numeric types shall be appropriate [conv]', 'Required'),
    '7.11.1': ('nullptr shall be the only form of the null-pointer-constant [support.types.nullptr] Implementation 2', 'Required'),
    '7.11.2': ('An array passed as a function argument shall not decay to a pointer', 'Required'),
    '7.11.3': ('A conversion from function type to pointer-to-function type shall only occur in appropriate contexts', 'Required'),
    '8.0.1': ('Parentheses should be used to make the meaning of an expression appropriately explicit', 'Advisory'),
    '8.1.1': ('A non-transient lambda shall not implicitly capture this', 'Required'),
    '8.1.2': ('Variables should be captured explicitly in a non-transient lambda', 'Advisory'),
    '8.2.1': ('A virtual base class shall only be cast to a derived class by means of dynamic_cast [expr.static.cast] / 11', 'Required'),
    '8.2.2': ('C-style casts and functional notation casts shall not be used [expr.type.conv] [expr.cast]', 'Required'),
    '8.2.3': ('A cast shall not remove any const or volatile qualification from the type accessed via a pointer or by reference [expr.const.cast] Undefined 1', 'Required'),
    '8.2.4': ('Casts shall not be performed between a pointer to function and any other type [expr.reinterpret.cast] Unspecified 6', 'Required'),
    '8.2.5': ('reinterpret_cast shall not be used [basic.types] / 2 [basic.compound] / 4 [expr.reinterpret.cast]', 'Required'),
    '8.2.6': ('An object with integral, enumerated, or pointer to void type shall not be cast to a pointer type [expr.reinterpret.cast] Unspecified 7 [expr.static.cast] Undefined 12; Unspecified 13', 'Required'),
    '8.2.7': ('A cast should not convert a pointer type to an integral type [expr.reinterpret.cast] Implementation 4, 5', 'Advisory'),
    '8.2.8': ('An object pointer type shall not be cast to an integral type other than std::uintptr_t or std::intptr_t [expr.reinterpret.cast] Implementation 4, 5 [cstdint.syn] [basic.compound] / 3', 'Required'),
    '8.2.9': ('The operand to typeid shall not be an expression of polymorphic class type [expr.typeid]', 'Required'),
    '8.2.10': ('Functions shall not call themselves, either directly or indirectly', 'Required'),
    '8.2.11': ('An argument passed via ellipsis shall have an appropriate type', 'Required'),
    '8.3.1': ('The built-in unary - operator should not be applied to an expression of unsigned type', 'Advisory'),
    '8.3.2': ('The built-in unary + operator should not be used [expr.unary.op] / 7', 'Advisory'),
    '8.7.1': ('Pointer arithmetic shall not form an invalid pointer [expr.add] Undefined 4', 'Required'),
    '8.7.2': ('Subtraction between pointers shall only be applied to pointers that address elements of the same array [expr.add] Undefined 5', 'Required'),
    '8.9.1': ('The built-in relational operators >, >=, < and <= shall not be applied to objects of pointer type, except where they point to elements of the same array [expr.rel] Unspecified 4', 'Required'),
    '8.14.1': ('The right-hand operand of a logical && or || operator should not contain persistent side effects', 'Advisory'),
    '8.18.1': ('An object or subobject must not be copied to an overlapping object [expr.ass] Undefined 8', 'Mandatory'),
    '8.18.2': ('The result of an assignment operator should not be used [expr.ass]', 'Advisory'),
    '8.19.1': ('The comma operator should not be used', 'Advisory'),
    '8.20.1': ('An unsigned arithmetic operation with constant operands should not wrap [expr.const]', 'Advisory'),
    '9.2.1': ('An explicit type conversion shall not be an expression statement [expr.type.conv] [stmt.expr]', 'Required'),
    '9.3.1': ('The body of an iteration-statement or a selection-statement shall be a compound-statement [Koenig] 24', 'Required'),
    '9.4.1': ('All if ... else if constructs shall be terminated with an else statement', 'Required'),
    '9.4.2': ('The structure of a switch statement shall be appropriate [stmt.switch] [dcl.attr.fallthrough]', 'Required'),
    '9.5.1': ('Legacy for statements should be simple [stmt.for]', 'Advisory'),
    '9.5.2': ('A for-range-initializer shall contain at most one function call [stmt.ranged]', 'Required'),
    '9.6.1': ('The goto statement should not be used', 'Advisory'),
    '9.6.2': ('A goto statement shall reference a label in a surrounding block', 'Required'),
    '9.6.3': ('The goto statement shall jump to a label declared later in the function body', 'Required'),
    '9.6.4': ('A function declared with the [[noreturn]] attribute shall not return [dcl.attr.noreturn]', 'Required'),
    '9.6.5': ('A function with non-void return type shall return a value on all paths [stmt.return]', 'Required'),
    '10.0.1': ('A declaration should not declare more than one variable or member variable', 'Advisory'),
    '10.1.1': ('The target type of a pointer or lvalue reference parameter should be const-qualified appropriately', 'Advisory'),
    '10.1.2': ('The volatile qualifier shall be used appropriately', 'Required'),
    '10.2.1': ('An enumeration shall be defined with an explicit underlying type', 'Required'),
    '10.2.2': ('Unscoped enumerations should not be declared [dcl.enum] / 2', 'Advisory'),
    '10.2.3': ('The numeric value of an unscoped enumeration with no fixed underlying type shall not be used [dcl.enum] Implementation 7', 'Required'),
    '10.3.1': ('There should be no unnamed namespaces in header files [namespace.unnamed]', 'Advisory'),
    '10.4.1': ('The asm declaration shall not be used [dcl.asm] Implementation 1', 'Required'),
    '11.3.1': ('Variables of array type should not be declared', 'Advisory'),
    '11.3.2': ('The declaration of an object should contain no more than two levels of pointer indirection', 'Advisory'),
    '11.6.1': ('All variables should be initialized [dcl.init]', 'Advisory'),
    '11.6.2': ('The value of an object must not be read before it has been set [dcl.init] Undefined 12', 'Mandatory'),
    '11.6.3': ('Within an enumerator list, the value of an implicitly-specified enumeration constant shall be unique', 'Required'),
    '12.2.1': ('Bit-fields should not be declared [class.bit] Implementation 1', 'Advisory'),
    '12.2.2': ('A bit-field shall have an appropriate type [class.bit] / 3, 4; Implementation 1 [basic.fundamental] / 5; Implementation 1', 'Required'),
    '12.2.3': ('A named bit-field with signed integer type shall not have a length of one bit', 'Required'),
    '12.3.1': ('The union keyword shall not be used [class.union] / 1, 5 [basic.life] 1; Undefined 4', 'Required'),
    '13.1.1': ('Classes should not be inherited virtually', 'Advisory'),
    '13.1.2': ('An accessible base class shall not be both virtual and non-virtual in the same hierarchy', 'Required'),
    '13.3.1': ('User-declared member functions shall use the virtual, override and final specifiers appropriately', 'Required'),
    '13.3.2': ('Parameters in an overriding virtual function shall not specify different default arguments', 'Required'),
    '13.3.3': ('The parameters in all declarations or overrides of a function shall either be unnamed or have identical names', 'Required'),
    '13.3.4': ('A comparison of a potentially virtual pointer to member function shall only be with nullptr [expr.eq] Unspecified 3', 'Required'),
    '14.1.1': ('Non-static data members should be either all private or all public', 'Advisory'),
    '15.0.1': ('Special member functions shall be provided appropriately', 'Required'),
    '15.0.2': ('User-provided copy and move member functions of a class should have appropriate signatures', 'Advisory'),
    '15.1.1': ("An object's dynamic type shall not be used from within its constructor or destructor [class.abstract] Undefined 6 [class.cdtor] Undefined 3, 4, 5", 'Required'),
    '15.1.2': ('All constructors of a class should explicitly initialize all of its virtual base classes and immediate base classes', 'Advisory'),
    '15.1.3': ('Conversion operators and constructors that are callable with a single argument shall be explicit', 'Required'),
    '15.1.4': ('All direct, non-static data members of a class should be initialized before the class object is accessible', 'Advisory'),
    '15.1.5': ('A class shall only define an initializer-list constructor when it is the only constructor [dcl.init.list]', 'Required'),
    '15.8.1': ('User-provided copy assignment operators and move assignment operators shall handle self-assignment [swappable.requirements] [moveassignable] [copyassignable]', 'Required'),
    '16.5.1': ('The logical AND and logical OR operators shall not be overloaded', 'Required'),
    '16.5.2': ('The address-of operator shall not be overloaded [expr.unary.op] Undefined 5', 'Required'),
    '16.6.1': ('Symmetrical operators should only be implemented as non-member functions', 'Advisory'),
    '17.8.1': ('Function templates shall not be explicitly specialized', 'Required'),
    '18.1.1': ('An exception object shall not have pointer type', 'Required'),
    '18.1.2': ('An empty throw shall only occur within the compound-statement of a catch handler [expr.throw] [except.handle] Implementation 9 [except.terminate] Implementation 2', 'Required'),
    '18.3.1': ('There should be at least one exception handler to catch all otherwise unhandled exceptions [except.terminate] Implementation 1.2, 1.10', 'Advisory'),
    '18.3.2': ('An exception of class type shall be caught by const reference or reference', 'Required'),
    '18.3.3': ('Handlers for a function-try-block of a constructor or destructor shall not refer to non-static members from their class or its bases [except.handle] Undefined 10', 'Required'),
    '18.4.1': ('Exception-unfriendly functions shall be noexcept [support.start.term] Implementation-defined 9.1', 'Required'),
    '18.5.1': ('A noexcept function should not attempt to propagate an exception to the calling function [except.terminate] Implementation 2', 'Advisory'),
    '18.5.2': ('Program-terminating functions should not be used [support.start.term] Implementation 3, 5, 9.1, 13 [except.terminate] Implementation 2', 'Advisory'),
    '19.0.1': ('A line whose first token is # shall be a valid preprocessing directive', 'Required'),
    '19.0.2': ('Function-like macros shall not be defined', 'Required'),
    '19.0.3': ('#include directives should only be preceded by preprocessor directives or comments [using.headers]', 'Advisory'),
    '19.0.4': ('#undef should only be used for macros defined previously in the same file [cpp.predefined] Undefined 4', 'Advisory'),
    '19.1.1': ('The defined preprocessor operator shall be used appropriately [cpp.cond] Undefined 8', 'Required'),
    '19.1.2': ('All #else, #elif and #endif preprocessor directives shall reside in the same file as the #if, #ifdef or #ifndef directive to which they are related', 'Required'),
    '19.1.3': ('All identifiers used in the controlling expression of #if or #elif preprocessing directives shall be defined prior to evaluation', 'Required'),
    '19.2.1': ('Precautions shall be taken in order to prevent the contents of a header file being included more than once', 'Required'),
    '19.2.2': ('The #include directive shall be followed by either a <filename> or "filename" sequence [cpp.include] Undefined 4', 'Required'),
    '19.2.3': ('The \' or " or \\ characters and the /* or // character sequences shall not occur in a header file name [lex.header] Implementation 2', 'Required'),
    '19.3.1': ('The # and ## preprocessor operators should not be used [cpp.stringize] Unspecified 2 [cpp.concat] Unspecified 3', 'Advisory'),
    '19.3.2': ('A macro parameter immediately following a # operator shall not be immediately followed by a ## operator [cpp.stringize] Unspecified 2 [cpp.concat] Unspecified 3', 'Required'),
    '19.3.3': ('The argument to a mixed-use macro parameter shall not be subject to further expansion', 'Required'),
    '19.3.4': ('Parentheses shall be used to ensure macro arguments are expanded appropriately [Koenig] 78-81', 'Required'),
    '19.3.5': ('Tokens that look like a preprocessing directive shall not occur within a macro argument [cpp.replace] Undefined 11', 'Required'),
    '19.6.1': ('The #pragma directive and the _Pragma operator should not be used [cpp.pragma] Implementation 1 [cpp.pragma.op] 1', 'Advisory'),
    '21.2.1': ('The library functions atof, atoi, atol and atoll from <cstdlib> shall not be used [C11] / 7.22.1; Undefined 1', 'Required'),
    '21.2.2': ('The string handling functions from <cstring>, <cstdlib>, <cwchar> and <cinttypes> shall not be used [cstring.syn] [cerrno.syn] [C11] / 7.1.4; Undefined 1 [C11] / 7.24.1; Undefined 1 [C11] / 7.29.4; Undefined 1', 'Required'),
    '21.2.3': ('The library function system from <cstdlib> shall not be used [C11] / 7.22.4.8; Undefined 2; Implementation 2, 3', 'Required'),
    '21.2.4': ('The macro offsetof shall not be used [support.types.layout] Undefined 1 [C11] / 7.19; Undefined 3', 'Required'),
    '21.6.1': ('Dynamic memory should not be used', 'Advisory'),
    '21.6.2': ('Dynamic memory shall be managed automatically [expr.delete]', 'Required'),
    '21.6.3': ('Advanced memory management shall not be used [expr.new]', 'Required'),
    '21.6.4': ('If a project defines either a sized or unsized version of a global operator delete, then both shall be defined [expr.delete] [new.delete.single]', 'Required'),
    '21.6.5': ('A pointer to an incomplete class type shall not be deleted [expr.delete] Undefined 5', 'Required'),
    '21.10.1': ('The features of <cstdarg> shall not be used', 'Required'),
    '21.10.2': ('The standard header file <csetjmp> shall not be used', 'Required'),
    '21.10.3': ('The facilities provided by the standard header file <csignal> shall not be used Appendix A: Summary of guidelines 235 Licensed to: CodeSecure, Inc. 28 Jan 2024, Unlimited users === PAGE 244 === Diagnostics library Assertions [assertions]', 'Required'),
    '22.3.1': ('The assert macro shall not be used with a constant-expression [dcl.dcl]', 'Required'),
    '22.4.1': ('The literal value zero shall be the only value assigned to errno', 'Required'),
    '23.11.1': ('The raw pointer constructors of std::shared_ptr and std::unique_ptr should not be used Strings library Null-terminated sequence utilities [c.strings]', 'Advisory'),
    '24.5.1': ('The character handling functions from <cctype> and <cwctype> shall not be used [C11] / 7.4; Undefined 1 [C11] / 7.30.1; Undefined 5', 'Required'),
    '24.5.2': ('The C++ Standard Library functions memcpy, memmove and memcmp from <cstring> shall not be used [cstring.syn]', 'Required'),
    '25.5.1': ('The setlocale and std::locale::global functions shall not be called [locale] Undefined 9', 'Required'),
    '25.5.2': ('The pointers returned by the C++ Standard Library functions localeconv, getenv, setlocale or strerror must only be used as if they have pointer to const-qualified type [clocale.syn] [cstdlib.syn] [cstring.syn] [C11] / 7.11.1.1; Undefined 8 [C11] / 7.11.2.1; Undefined 8 [C11] / 7.22.4.6; Undefined 4 [C11] / 7.24.6.2; Undefined 3', 'Mandatory'),
    '25.5.3': ('The pointer returned by the C++ Standard Library functions asctime, ctime, gmtime, localtime, localeconv, getenv, setlocale or strerror must not be used following a subsequent call to the same function', 'Mandatory'),
    '26.3.1': ('std::vector should not be specialized with bool [container.requirements.dataraces]', 'Advisory'),
    '28.3.1': ('Predicates shall not have persistent side effects [algorithms.requirements] [alg.sorting]', 'Required'),
    '28.6.1': ('The argument to std::move shall be a non-const lvalue [forward] [class.copy.ctor] [class.copy.assign]', 'Required'),
    '28.6.2': ('Forwarding references and std::forward shall be used together [dcl.ref] [temp.deduct.call]', 'Required'),
    '28.6.3': ('An object shall not be used while in a potentially moved-from state', 'Required'),
    '28.6.4': ('The result of std::remove, std::remove_if, std::unique and empty shall be used [container.requirements.general] [alg.modifying.operations]', 'Required'),
    '30.0.1': ('The C Library input/output functions shall not be used', 'Required'),
    '30.0.2': ('Reads and writes on the same file stream shall be separated by a positioning operation [filebuf] [C11] / 7.21.5.3; Undefined 7', 'Required'),
}

# The standard appends the ISO clause references and the Undefined /
# Implementation markers to a title; they are references, not part of the
# requirement, so they are dropped before the text is compared with the
# description of a rule.
_REFERENCES = re.compile(
    r"\[[^\]]*\]|\b(?:Undefined|Implementation|NDR|Unspecified)\s+\d+")


def title(section):
    """The title of a section, or an empty string when unknown."""
    entry = SECTIONS.get(section)
    return entry[0] if entry else ""


def requirement(section):
    """The requirement text of a section, without the reference marks."""
    entry = SECTIONS.get(section)
    if not entry:
        return ""
    text = _REFERENCES.sub(" ", entry[0])
    text = re.sub(r"\s+/", " ", text)
    return " ".join(text.split())


def category(section):
    """The category of a section, or an empty string when unknown."""
    entry = SECTIONS.get(section)
    return entry[1] if entry else ""
