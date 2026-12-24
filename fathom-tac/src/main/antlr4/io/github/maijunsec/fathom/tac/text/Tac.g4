grammar Tac;

/**
 * TAC (Three-Address Code) text format (ANTLR4 grammar).
 *
 * Mirrors the core IR records in {@code io.github.maijunsec.fathom.tac.ir}: a program is a
 * list of functions, each function is a list of labelled blocks, and each
 * block is a sequence of instructions terminated by a control transfer.
 *
 * The generated parser/lexer live in package {@code io.github.maijunsec.fathom.tac.text}
 * (set via the maven-antlr-plugin {@code -package} argument, not via
 * {@code @header}).
 */

program
    : preprocessorNote* function+ EOF
    ;

preprocessorNote
    : PP_NOTE
    ;

function
    : 'function' name '(' params? ')' '{' block+ '}'
    ;

params
    : param (',' param)*
    ;

param
    : typeName IDENT
    ;

block
    : label ':' instr*
    ;

label
    : IDENT
    ;

// ───────────────────────────────── Instructions ─────────────────────────────────

instr
    : assignInstr
    | allocaInstr
    | binaryOpInstr
    | unaryOpInstr
    | castInstr
    | loadInstr
    | storeInstr
    | gepInstr
    | extractValueInstr
    | insertValueInstr
    | memberLoadInstr
    | memberStoreInstr
    | arrayLoadInstr
    | arrayStoreInstr
    | callInstr
    | invokeInstr
    | allocInstr
    | freeInstr
    | vaStartInstr
    | vaArgInstr
    | vaEndInstr
    | variadicCallInstr
    | fenceInstr
    | atomicLoadInstr
    | atomicStoreInstr
    | atomicRmwInstr
    | atomicCmpXchgInstr
    | gotoInstr
    | branchInstr
    | returnInstr
    | switchInstr
    | landingPadInstr
    | resumeInstr
    | phiInstr
    | nopInstr
    | commentInstr
    ;

assignInstr       : operand '=' operand ';' ;
allocaInstr       : operand '= alloca' typeName ',' STRING ',' INT ';' ;
binaryOpInstr     : operand '=' operand binopSymbol operand ';' ;
unaryOpInstr      : operand '=' unopSymbol operand ';' ;
castInstr         : operand '= cast' typeName '(' operand ')' ';' ;
loadInstr         : operand '=' '*' '(' operand ')' ';' ;
storeInstr        : '*' '(' operand ')' '=' operand ';' ;

gepInstr          : operand '= gep' operand (',' operand)* ']' ';' ;
extractValueInstr  : operand '= extractvalue' operand (',' INT)* ']' ';' ;
insertValueInstr   : operand '= insertvalue' operand ',' operand (',' INT)* ']' ';' ;

memberLoadInstr   : operand '=' operand '.' IDENT ';' ;
memberStoreInstr  : operand '.' IDENT '=' operand ';' ;
arrayLoadInstr    : operand '=' operand '[' operand ']' ';' ;
arrayStoreInstr   : operand '[' operand ']' '=' operand ';' ;

callInstr         : (operand '=')? operand '(' (operand (',' operand)*)? ')' ';' ;
invokeInstr       : (operand '=')? 'invoke' operand '(' (operand (',' operand)*)? ')'
                    'normal=' IDENT 'unwind=' IDENT ';' ;

allocInstr        : operand '=' 'new' STRING '(' (operand (',' operand)*)? ')' ';' ;
freeInstr          : 'delete' operand ';' ;

vaStartInstr       : 'va_start' operand ';' ;
vaArgInstr         : operand '=' 'va_arg' operand ',' typeName ';' ;
vaEndInstr         : 'va_end' operand ';' ;
variadicCallInstr  : (operand '=')? 'vcall' operand '(' (operand (',' operand)*)?
                     (',' '... ' operand (',' operand)* '...')? ')' ';' ;

fenceInstr         : 'fence' memoryOrder ';' ;
atomicLoadInstr    : operand '=' 'load' 'atomic' memoryOrder typeName ',' operand ';' ;
atomicStoreInstr   : 'store' 'atomic' memoryOrder operand ',' operand ';' ;
atomicRmwInstr     : operand '=' 'atomicrmw' memoryOrder rmwOp operand ',' operand ';' ;
atomicCmpXchgInstr : operand '=' 'cmpxchg' memoryOrder '/' memoryOrder
                     operand ',' operand ',' operand ';' ;

gotoInstr          : 'goto' IDENT ';' ;
branchInstr        : 'if' operand 'goto' IDENT 'else' 'goto' IDENT ';' ;
returnInstr        : 'return' (operand)? ';' ;

switchInstr        : 'switch' operand '{'
                     (INT '->' IDENT ';')+
                     'default' '->' IDENT '}' ';' ;

landingPadInstr   : 'landingpad' operand catchClause+ ';' ;
catchClause        : 'catch' '(' typeName '->' IDENT ')' ;
resumeInstr        : 'resume' ';' ;

phiInstr           : operand '=' 'phi' phiIncoming (',' phiIncoming)* ')' ';' ;
phiIncoming        : operand '@' IDENT ;

nopInstr           : 'nop' ';' ;
commentInstr       : '//' (~'\n')* ;

// ───────────────────────────────────── Operands ─────────────────────────────────

operand
    : varOperand
    | intOperand
    | floatOperand
    | stringOperand
    | charOperand
    | trueOperand
    | falseOperand
    | nullOperand
    | addrOperand
    ;

varOperand     : IDENT '_' INT ':' typeName ;
intOperand     : INT ':' typeName ;
floatOperand   : FLOAT ':' typeName ;
stringOperand  : STRING ':' typeName ;
charOperand    : CHAR ':' typeName ;
trueOperand    : 'true' ':' typeName ;
falseOperand   : 'false' ':' typeName ;
nullOperand    : 'null' ':' typeName ;
addrOperand    : '&' IDENT ;

// ───────────────────────────────────── Types ───────────────────────────────────

typeName
    : 'void'
    | 'i1' | 'i8' | 'i16' | 'i32' | 'i64' | 'i128'
    | 'u8' | 'u16' | 'u32' | 'u64'
    | 'f32' | 'f64' | 'fp80' | 'fp128'
    | 'ptr' '<' typeName '>'
    | 'ref' '<' typeName '>'
    | 'arr' '<' typeName ',' INT '>'
    | 'struct' IDENT '{' typeField (',' typeField)* '}'
    | 'union'  IDENT '{' typeName (',' typeName)* '}'
    | 'func' '<' typeName '(' (typeName (',' typeName)*)? ')' '>'
    | 'vec' '<' INT ',' typeName '>'
    | 'complex' '<' typeName '>'
    | '_Atomic' '<' typeName '>'
    | 'qual' '<' qualifier (',' qualifier)* ';' typeName '>'
    | 'mem-ptr' '<' typeName ',' typeName '>'
    ;

typeField    : typeName IDENT ;

qualifier     : 'const' | 'volatile' | 'restrict' ;

// ─────────────────────────────────── Symbols ───────────────────────────────────

binopSymbol   : '+' | '-' | '*' | '/' | '%' | '&' | '|' | '^'
               | '<<' | '>>' | '==' | '!=' | '<' | '<=' | '>' | '>='
               | '&&' | '||' | ',' ;
unopSymbol    : '-' | '+' | '!' | '~' ;
memoryOrder   : 'relaxed' | 'consume' | 'acquire' | 'release' | 'acq_rel' | 'seq_cst' ;
rmwOp         : 'add' | 'sub' | 'and' | 'or' | 'xor' | 'nand'
               | 'min' | 'max' | 'umin' | 'umax' | 'xchg' ;

name          : IDENT ;

// ─────────────────────────────────── Lexer ─────────────────────────────────────

IDENT  : [a-zA-Z_][a-zA-Z_0-9]* ;
INT    : [0-9]+ ;
FLOAT  : [0-9]+ '.' [0-9]+ ([eE][+-]?[0-9]+)? ;
STRING : '"' (~'"' | '\\"')* '"' ;
CHAR   : '\'' (~'\'' | '\\\'') '\'' ;
PP_NOTE : '#' ~[\r\n]* ;

LINE_COMMENT : '//' ~[\r\n]* -> skip ;
BLOCK_COMMENT: '/*' .*? '*/' -> skip ;

WS     : [ \t\r\n]+ -> skip ;