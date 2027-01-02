/**
 * @file Goose grammar for tree-sitter
 * @license Apache-2.0
 */

/// <reference types="tree-sitter-cli/dsl" />
// @ts-check

// Tree-sitter grammar for Goose (https://github.com/aardappel/goose), after
// the compiler's recursive-descent parser (src/parser.h in that repository)
// and the spec's grammar sketch (docs/goose_spec.md, Appendix D).
//
// The grammar is laxer than the compiler where laxness keeps it small
// (declaration modifiers in any order, any expression as an assignment
// target); it never rejects a program the compiler accepts. Control
// constructs appear only where the compiler parses a full expression, never
// as an operand, so a statement that is one ends at its `}`. Struct literals
// and trailing blocks are not excluded from scrutinee position: the parse
// that reads `if x {` as a struct literal fails at the missing body.

const PREC = {
  COALESCE: 0,
  OR: 1,
  AND: 2,
  EQUALITY: 3,
  COMPARE: 4,
  BIT_OR: 5,
  BIT_XOR: 6,
  BIT_AND: 7,
  SHIFT: 8,
  ADDITIVE: 9,
  MULTIPLICATIVE: 10,
  UNARY: 11,
  POSTFIX: 12,
};

const PRIMITIVE_TYPES = [
  'bool', 'varint',
  'i8', 'i16', 'i32', 'i64',
  'u8', 'u16', 'u32', 'u64',
  'f32', 'f64',
];

const UNSIGNED_TYPES = ['u8', 'u16', 'u32', 'u64'];

const ASSIGNMENT_OPERATORS = [
  '=', '.=', '+=', '-=', '*=', '/=', '%=', '&=', '|=', '^=', '<<=', '>>=',
];

function sep1(rule, separator) {
  return seq(rule, repeat(seq(separator, rule)));
}

function commaSep(rule) {
  return optional(seq(sep1(rule, ','), optional(',')));
}

function commaSep1(rule) {
  return seq(sep1(rule, ','), optional(','));
}

// The binary operators, loosest first, over the operand rule given: the
// expression grammar's operands, or a `const if` condition's.
function binaryExpressions(operand) {
  const table = [
    ['??', PREC.COALESCE],
    ['||', PREC.OR],
    ['&&', PREC.AND],
    ['==', PREC.EQUALITY],
    ['!=', PREC.EQUALITY],
    ['.==', PREC.EQUALITY],
    ['.!=', PREC.EQUALITY],
    ['<', PREC.COMPARE],
    ['<=', PREC.COMPARE],
    ['>', PREC.COMPARE],
    ['>=', PREC.COMPARE],
    ['|', PREC.BIT_OR],
    ['^', PREC.BIT_XOR],
    ['&', PREC.BIT_AND],
    ['<<', PREC.SHIFT],
    ['>>', PREC.SHIFT],
    ['+', PREC.ADDITIVE],
    ['-', PREC.ADDITIVE],
    ['*', PREC.MULTIPLICATIVE],
    ['/', PREC.MULTIPLICATIVE],
    ['%', PREC.MULTIPLICATIVE],
  ];
  return choice(...table.map(([operator, precedence]) =>
    prec.left(precedence, seq(
      field('left', operand),
      field('operator', operator),
      field('right', operand),
    ))));
}

module.exports = grammar({
  name: 'goose',

  word: $ => $.identifier,

  extras: $ => [/\s/, /﻿/, $.line_comment, $.block_comment],

  // Block comments nest, which a regular token cannot match. Right after
  // `return`, `from` is the keyword only where a name follows it, as the
  // compiler decides, which a regular token cannot look ahead for: there the
  // scanner reads it as one of these two.
  externals: $ => [$.block_comment, $._return_from, $._from_name, $._auto_semi, $._expr_semi],

  supertypes: $ => [$._expression, $._type],

  conflicts: $ => [
    // `{ a, b => … }` against `{ a, b = f(); }`, and `{ a => … }` against a
    // block whose value is `a`.
    [$._expression_name, $.function_value_parameter],
    [$._qualified_name, $.function_value_parameter],
    // `Name.Variant { … }` against a field access, and `f<T>(x)`,
    // `x.f<T>(y)`, `Name<T> { … }` or `Name<T>.Variant` against a
    // comparison: what follows decides.
    [$._primary_expression, $.struct_literal],
    [$._primary_expression, $._callee, $.struct_literal, $.variant_constant],
    [$.struct_literal, $.variant_constant],
    [$._postfix_expression, $._callee],
    // `if f(x) {` against a trailing block, and `if f()? {` against a try block handler.
    [$.call_expression, $._trailing_call],
    [$.try_expression, $._try_block_expression],
    [$.try_expression, $._try_map_expression],
    // `const if (a` against the parenthesized expression a condition's
    // operand may also be: both parse, and the condition's reading wins.
    [$._const_condition, $._value_expression],
    // `x is Variant &v` / `x is .Variant &v` vs `x is .Variant` followed by `&`, `x is 1..10`, and `.Variant` vs `.Variant { ... }`.
    [$._expression_name, $.variant_pattern],
    [$._pattern_bound, $.variant_pattern],
    [$._is_pattern, $.range_pattern],
    [$.bare_variant, $.bare_variant_literal],
  ],

  rules: {
    source_file: $ => seq(optional($.shebang), repeat($._top_level_item)),

    shebang: _ => token(seq('#!', /[ \t]*\/[^\n]*/)),

    _top_level_item: $ => choice(
      $.namespace_declaration,
      $.namespace_alias,
      $.import_declaration,
      $.import_file_declaration,
      $.struct_declaration,
      $.enum_declaration,
      $.type_alias_declaration,
      $.function_declaration,
      $.extern_block,
      $.variable_declaration,
      $.insert_declaration,
      $.check_directive,
      $.platform_directive,
      $.expect_declaration,
      $.tagged_directive,
      $.const_if_top,
      $.note,
      $.defer_statement,
      $.guard_statement,
      $.const_assert_statement,
      $.const_for_statement,
      $.assignment_statement,
      $.increment_statement,
      alias($._top_expression_statement, $.expression_statement),
      $._block_ended_expression,
      prec(1, alias($._trailing_call, $.call_expression)),
    ),

    _semi: $ => choice(';', $._auto_semi),

    _top_expression_statement: $ => seq(choice($.binary_expression, $.is_expression, $.unary_expression, $._postfix_expression, $._jump_expression), $._semi),

    platform_directive: $ => seq(
      '#',
      'platform',
      field('name', $.identifier),
      optional(seq('(', commaSep(seq(field('key', $.identifier), '=', field('value', $._expression))), ')')),
      $._semi,
    ),

    const_if_top: $ => seq(
      $._const_if_head,
      '{', repeat($._top_level_item), '}',
      repeat(seq('else', $._const_else_if_head, '{', repeat($._top_level_item), '}')),
      optional(seq('else', '{', repeat($._top_level_item), '}')),
    ),

    check_directive: $ => seq(
      '#',
      'check',
      choice(
        seq('#', 'run', field('call', $._expression), ';'),
        seq(optional('#'), $.tagged_string, optional(';')),
      ),
    ),

    expect_declaration: $ => seq(
      'expect',
      field('condition', $._expression),
      $._semi,
    ),

    _note_payload: $ => prec.right(choice(
      seq('.', field('body', $.initializer_list)),
      seq(
        field('name', $._qualified_name),
        optional(field('type_arguments', $.type_arguments)),
        optional(choice(
          seq('(', commaSep(choice($._expression, seq($.identifier, '=', $._expression))), ')'),
          field('body', $.initializer_list),
        )),
      ),
    )),

    note: $ => prec.right(choice(
      seq(
        '@',
        optional('!'),
        choice(
          seq('#', $.tagged_string),
          $.tagged_string,
          $._note_payload,
        ),
        optional(';'),
      ),
      seq(
        '#',
        optional('!'),
        $._note_payload,
        optional(';'),
      ),
    )),

    tagged_directive: $ => prec.right(2, seq(
      '#',
      $.tagged_string,
      optional(';'),
    )),

    namespace_declaration: $ => seq('namespace', field('name', $.identifier), $._semi),

    // `namespace g = image;`: `g::x` reads as `image::x` in this file.
    namespace_alias: $ => seq('namespace', field('name', $.identifier), '=', field('target', $.identifier), $._semi),

    // `import a.b;`, `import std, os, fs;`, `import .a.b;` (relative), `import name from "source";`.
    // `#import a.b;` is for the programs of `#run`s alone.
    import_declaration: $ => seq(
      choice('import', seq('#', 'import')),
      choice(
        seq(field('path', $.import_path), 'from', field('source', $.string_literal)),
        sep1(seq(optional('.'), field('path', $.import_path)), ','),
      ),
      $._semi,
    ),

    import_path: $ => sep1($.identifier, '.'),

    // `#import_file "path" as name;` and `#import_dir "path" [as name];`.
    import_file_declaration: $ => choice(
      seq('#', 'import_file', field('path', $.string_literal), 'as', field('name', $.identifier), $._semi),
      seq('#', 'import_dir', field('path', $.string_literal), optional(seq('as', field('name', $.identifier))), $._semi),
    ),

    // `#insert #run f(args);` at file scope: the program f runs at compile
    // time, and the text it emits is declarations of this file.
    insert_declaration: $ => seq('#', 'insert', optional(seq('(', 'whole_program', ')')), '#', 'run', field('call', $._expression), ';'),

    // `name`, `ns::name`, or `::name`.
    scoped_identifier: $ => prec(1, seq(
      optional(field('namespace', $.identifier)),
      '::',
      field('name', $.identifier),
    )),

    _qualified_name: $ => choice($.identifier, $.scoped_identifier),

    // --- Declarations ---

    // `sealed`, `root`, and `soa` are keywords only before `struct`, at the top level.
    struct_declaration: $ => seq(
      optional(choice('sealed', 'root', 'soa')),
      'struct',
      field('name', $._qualified_name),
      optional(field('type_parameters', $.type_parameters)),
      choice(
        seq(repeat(choice($.const_requires_clause, $.invariant_clause)), field('body', $.field_declaration_list)),
        seq('(', commaSep($._type), ')', repeat($.invariant_clause), $._semi),
      ),
    ),

    const_requires_clause: $ => seq(
      choice('const', '#'),
      'requires',
      field('condition', $._const_condition),
      optional(seq(',', field('message', $.string_literal))),
    ),

    field_declaration_list: $ => seq(
      '{',
      repeat(choice(
        seq($.const_if_fields, optional(',')),
        seq(choice($.field_declaration, $.pad_declaration), ','),
      )),
      optional(choice($.field_declaration, $.pad_declaration)),
      '}',
    ),

    const_if_fields: $ => seq(
      $._const_if_head,
      field('consequence', $.field_declaration_list),
      repeat(seq('else', $._const_else_if_head, field('consequence', $.field_declaration_list))),
      optional(seq('else', field('alternative', $.field_declaration_list))),
    ),

    field_declaration: $ => seq(
      repeat($.note),
      optional('sealed'),
      optional(choice('let', 'const')),
      field('name', $.identifier),
      ':',
      field('type', $._type),
      optional(seq('=', field('default', $._expression))),
    ),

    pad_declaration: $ => seq('pad', optional(field('size', $.int_literal))),

    enum_declaration: $ => seq(
      'enum',
      field('name', $._qualified_name),
      optional(field('type_parameters', $.type_parameters)),
      '{',
      commaSep($.enum_variant),
      '}',
    ),

    enum_variant: $ => seq(
      field('name', $.identifier),
      optional(field('body', $.field_declaration_list)),
    ),

    type_alias_declaration: $ => seq(
      'type',
      field('name', $._qualified_name),
      '=',
      field('type', $._type),
      $._semi,
    ),

    type_parameters: $ => seq('<', commaSep1(choice($.type_parameter, $.integer_parameter)), '>'),

    integer_parameter: $ => seq(
      field('type', alias('i64', $.primitive_type)),
      field('name', $.identifier),
    ),

    type_parameter: $ => seq(
      optional('const'),
      field('name', $.identifier),
      optional(seq(':', field('bound', $._type))),
    ),

    // Function body: block, single-expression `= expr`, or extern symbol/empty `;`.
    function_declaration: $ => seq(
      repeat($.function_modifier),
      choice('fn', 'thread_fn'),
      field('name', $._qualified_name),
      optional(field('type_parameters', $.type_parameters)),
      field('parameters', $.parameters),
      optional(seq('->', sep1($._result, ','))),
      // A coroutine's: what it yields, and what a resume passes it.
      optional(seq('yield', field('yields', $._type))),
      optional(seq('resume', field('resumes', $._type))),
      repeat(choice($.contract_clause, $.const_requires_clause)),
      choice(
        field('body', $.block),
        seq('=', field('body', $._expression), $._semi),
        seq(optional(seq($._symbol, repeat($.contract_clause))), ';'),
      ),
    ),

    // `requires` and `ensures` are keywords only after a signature.
    contract_clause: $ => seq(
      field('kind', choice('requires', 'ensures')),
      field('condition', $._expression),
    ),

    // A result, by a name an `ensures` clause can use or without one.
    _result: $ => seq(
      optional(seq(field('result_name', $.identifier), ':')),
      field('result', $._type),
    ),

    // `extern "lib" { ... }`: functions bound from a shared library, each
    // written without `extern`, with `= "sym"` for its symbol.
    extern_block: $ => seq(
      'extern',
      field('library', $.string_literal),
      '{',
      repeat($.extern_member),
      '}',
    ),

    extern_member: $ => seq(
      optional('pure'),
      'fn',
      field('name', $._qualified_name),
      optional(field('type_parameters', $.type_parameters)),
      field('parameters', $.parameters),
      optional(seq('->', field('result', sep1($._result, ',')))),
      repeat($.contract_clause),
      optional(seq($._symbol, repeat($.contract_clause))),
      $._semi,
    ),

    // `= "sym"` after an extern's signature: the C symbol it binds.
    _symbol: $ => prec(1, seq('=', field('symbol', $.string_literal))),

    // `export` takes the C symbol's name, as `extern` did before the
    // symbol moved after the signature (still accepted, deprecated).
    function_modifier: $ => choice(
      'trusted',
      'pure',
      'checkfree',
      'abortfree',
      'simd',
      'inline',
      'recursive',
      'coro',
      seq('deprecated', optional($.string_literal)),
      'pure',
      seq('export', optional($.string_literal)),
      seq('extern', optional($.string_literal)),
    ),

    parameters: $ => seq('(', commaSep($.parameter), ')'),

    parameter: $ => seq(
      optional('var'),
      optional('&'),
      choice(
        seq(
          field('name', $.identifier),
          optional(choice(
            seq('.', field('variant', $.identifier), optional(choice($.destr_struct, $.destr_tuple))),
            $.destr_struct,
            $.destr_tuple,
          )),
        ),
        seq('.', $.destr_struct),
        $.destr_slice,
      ),
      optional(seq(':', optional('distinct'), field('type', $._type))),
      optional(seq('=', field('default', $._expression))),
    ),

    // Globals and locals; `.=` binds a reference.
    variable_declaration: $ => seq(
      optional(seq('reusable', optional(seq('[', ']')))),
      choice('let', seq(optional(alias($.identifier, 'reduce')), 'var'), 'const'),
      choice(
        seq(
          field('name', $._qualified_name),
          optional(choice(
            $.destr_struct,
            $.destr_tuple,
            repeat1(seq(',', field('name', choice($._qualified_name, alias('assert', $.identifier))))),
          )),
        ),
        seq(
          field('name', alias('assert', $.identifier)),
          repeat(seq(',', field('name', choice($._qualified_name, alias('assert', $.identifier))))),
        ),
        $.destr_anon,
      ),
      optional(seq(':', field('type', $._type))),
      optional(seq(choice('=', '.='), sep1(field('value', $._expression), ','))),
      $._semi,
    ),

    destr_struct: $ => seq('{', commaSep(choice('..', $.destr_field)), '}'),
    destr_field: $ => seq(optional('&'), field('name', $.identifier), optional(seq(':', $.destr_item))),
    destr_tuple: $ => seq('(', commaSep($.destr_item), ')'),
    destr_slice: $ => seq('[', commaSep(choice(seq('..', optional($.identifier)), $.destr_item)), ']'),
    destr_body: $ => choice($.destr_struct, $.destr_tuple),
    destr_anon: $ => choice(seq('.', $.destr_struct), $.destr_slice),
    destr_item: $ => choice(
      seq($.identifier, optional($.destr_body)),
      seq('&', $.identifier),
      $.destr_anon,
    ),

    // --- Types ---

    _type: $ => choice($._type_no_index, $.index_type),

    // A for binder's type, which its loop's own `in` follows: an index type
    // there needs parentheses.
    _type_no_index: $ => choice(
      $._postfix_type,
      $.const_type,
      $.linear_type,
    ),

    // `const` qualifies the first reference or slice built on the base type.
    const_type: $ => seq('const', $._postfix_type),

    // `linear` qualifies the same one, and comes before `const`.
    linear_type: $ => seq('linear', choice($._postfix_type, $.const_type)),

    _postfix_type: $ => choice(
      $.primitive_type,
      $.named_type,
      $.struct_type,
      $.function_type,
      $.parenthesized_type,
      $.array_type,
      $.slice_type,
      $.reference_type,
      $.optional_type,
      $.variable_mode_type,
      $.variant_type,
    ),

    struct_type: $ => seq('struct', field('body', $.field_declaration_list)),

    // Ends before an `in`, which in a for binder's type is the loop's.
    primitive_type: _ => prec(1, choice(...PRIMITIVE_TYPES)),

    named_type: $ => prec.right(seq(
      field('name', $._qualified_name),
      optional(field('arguments', $.type_arguments)),
    )),

    type_arguments: $ => seq('<', commaSep1(choice($._type, $.int_literal, $.char_literal, $.boolean_literal, $.string_literal, seq('-', $.int_literal))), '>'),

    function_type: $ => prec.right(1, seq(
      'fn',
      optional(seq(
        '(',
        commaSep($._type),
        ')',
        optional(seq('->', choice(
          field('result', $._type),
          seq('(', commaSep(field('result', $._type)), ')'),
        ))),
      )),
    )),

    parenthesized_type: $ => seq('(', $._type, ')'),

    // `T[k]`, `T[]`, `T[u16]`, `T[..k]`, `T[>..]`, `T[>..<]`.
    array_type: $ => prec(1, seq(
      field('element', $._postfix_type),
      '[',
      optional(choice(
        field('size', $._expression),
        field('length', alias(choice(...UNSIGNED_TYPES, 'varint'), $.primitive_type)),
        seq('..', optional(field('capacity', $._expression))),
        seq('>', '..', optional('<')),
      )),
      ']',
    )),

    slice_type: $ => prec(1, seq(field('element', $._postfix_type), '[', ':', ']')),

    // `T&`, and the relative `T&<u8>` / `T&<u32 in pool>`.
    reference_type: $ => prec.right(1, seq(
      field('target', $._postfix_type),
      '&',
      optional(seq(
        '<',
        field('width', alias(choice(...UNSIGNED_TYPES, 'varint'), $.primitive_type)),
        optional(seq('in', field('pool', $.storage_name))),
        '>',
      )),
    )),

    optional_type: $ => prec(1, seq(field('target', $._postfix_type), '?')),

    variable_mode_type: $ => prec(1, seq(field('target', $._postfix_type), '..')),

    variant_type: $ => prec(1, seq(
      field('target', $._postfix_type),
      '.',
      field('variant', $.identifier),
    )),

    // `u32 in nodes` / `u32 in? nodes` / `u32 upto nodes`: takes no postfix.
    index_type: $ => seq(
      optional('const'),
      alias(choice(...UNSIGNED_TYPES), $.primitive_type),
      choice(seq('in', optional('?')), 'upto'),
      field('domain', $.storage_name),
    ),

    // A global, or a field path into one (`pool.items`): an index type's
    // domain and a relative reference's pool name. Greedy, as the compiler's
    // parser is: a `.` after `x as u8 in pool` extends the name.
    storage_name: $ => prec.right(seq(
      $._qualified_name,
      repeat(seq('.', field('field', $.identifier))),
    )),

    // --- Statements ---

    block: $ => seq('{', optional($._block_body), '}'),

    _block_body: $ => choice(
      seq(repeat1($._statement), optional($._tail_expression)),
      $._tail_expression,
    ),

    // A block's value; the block-ended constructs stand as statements there.
    _tail_expression: $ => choice($._value_expression, $._jump_expression),

    _statement: $ => choice(
      $.variable_declaration,
      $.function_declaration,
      $.const_for_statement,
      $.const_if_statement,
      $.const_assert_statement,
      $.guard_statement,
      $.defer_statement,
      $.assignment_statement,
      $.increment_statement,
      $.expression_statement,
      $.tagged_directive,
      $._block_ended_expression,
      prec(1, alias($._trailing_call, $.call_expression)),
      $.empty_statement,
    ),

    expression_statement: $ => choice(
      seq(choice($._value_expression, $._jump_expression), ';'),
      seq(choice(
        $.binary_expression, $.is_expression, $.unary_expression, $.run_expression,
        $._primary_expression, $.call_expression, $.index_expression,
        $.slice_expression, $.field_expression, $.cast_expression,
        $.try_expression, alias($._try_map_expression, $.try_expression),
        $._jump_expression,
      ), $._expr_semi),
    ),

    empty_statement: _ => ';',

    // `a, b = f();` takes a call's results; `a, b = x, y;` parallel multi-assign.
    assignment_statement: $ => seq(
      sep1(field('left', $._value_expression), ','),
      field('operator', choice(...ASSIGNMENT_OPERATORS)),
      sep1(field('right', $._expression), ','),
      $._semi,
    ),

    increment_statement: $ => seq(
      field('operand', $._value_expression),
      field('operator', choice('++', '--')),
      $._semi,
    ),

    // Guards the rest of the block it is in.
    guard_statement: $ => seq(
      'guard',
      field('condition', $._expression),
      choice($._semi, seq('else', field('alternative', $.block))),
    ),

    // Runs its body when the block it is in ends: a block, or one of the
    // statements that start with an expression.
    defer_statement: $ => seq(
      'defer',
      field('body', choice(
        $.assignment_statement,
        $.increment_statement,
        alias($._defer_expression_statement, $.expression_statement),
        $._block_ended_expression,
        prec(1, alias($._trailing_call, $.call_expression)),
      )),
    ),

    _defer_expression_statement: $ => choice(
      seq(choice($._value_expression, $._jump_expression), ';'),
      seq(choice(
        $.binary_expression, $.is_expression, $.unary_expression, $.run_expression,
        $._primary_expression, $.call_expression, $.index_expression,
        $.slice_expression, $.field_expression, $.cast_expression,
        $.try_expression, alias($._try_map_expression, $.try_expression),
        $._jump_expression,
      ), $._auto_semi),
    ),

    // Compile-time expansion over fields, variants, types, or constants.
    const_for_statement: $ => seq($._const_for_head, field('body', $.block)),

    _const_for_head: $ => seq(
      choice('const', '#'),
      'for',
      '<',
      commaSep1(field('name', $.identifier)),
      '>',
      'in',
      field('source', choice($.const_for_types, $.const_for_constants)),
    ),

    const_for_types: $ => seq(
      choice('fields', 'variants', 'types'),
      '<',
      commaSep($._type),
      '>',
    ),

    const_for_constants: $ => seq('[', commaSep($._expression), ']'),

    // Compile-time selection on a constant condition: `const if c { … }
    // else const if d { … } else { … }`.
    const_if_statement: $ => seq(
      $._const_if_head,
      field('consequence', $.block),
      repeat(seq('else', $._const_else_if_head, field('consequence', $.block))),
      optional(seq('else', field('alternative', $.block))),
    ),

    _const_if_head: $ => seq(choice('const', '#'), 'if', field('condition', $._const_condition)),
    _const_else_if_head: $ => seq(optional(choice('const', '#')), 'if', field('condition', $._const_condition)),

    // A condition that holds in every specialization, or the compile fails
    // with the message: `const assert c, "message";` or `#assert c [, "message"];`.
    const_assert_statement: $ => seq(
      choice('const', '#'),
      'assert',
      field('condition', $._const_condition),
      optional(seq(',', field('message', $.string_literal))),
      $._semi,
    ),

    // A condition is the expression grammar with the queries as primaries.
    // A query is parsed here only, so `has_default`, `same` and `holds_linear`
    // are identifiers elsewhere. A parenthesized condition without a query
    // parses as an ordinary parenthesized expression too; the dynamic
    // precedence keeps the condition's reading.
    _const_condition: $ => choice(
      alias($._const_binary_expression, $.binary_expression),
      alias($._const_unary_expression, $.unary_expression),
      prec.dynamic(1, alias($._const_parenthesized_expression, $.parenthesized_expression)),
      $._postfix_expression,
    ),

    _const_binary_expression: $ => binaryExpressions($._const_condition),

    _const_unary_expression: $ => prec(PREC.UNARY, seq(
      field('operator', choice('-', '!', '~')),
      field('operand', $._const_condition),
    )),

    _const_parenthesized_expression: $ => seq('(', $._const_condition, ')'),

    // Compile-time type/layout/note queries (`sizeof<T>`, `has_note<A, "pk">`, `is_int<T>`, etc.).
    const_query: $ => seq(
      field('name', alias(choice(
        'has_default', 'same', 'holds_linear', 'holds_note',
        'has_note', 'note_arg',
        'sizeof', 'alignof', 'offsetof', 'typename',
        'is_int', 'is_signed', 'is_float', 'is_bool', 'is_struct', 'is_enum', 'is_slice', 'is_array',
      ), $.identifier)),
      '<',
      commaSep1(choice($._type, $.string_literal)),
      '>',
    ),

    // --- Expressions ---

    _expression: $ => choice(
      $._value_expression,
      $._block_ended_expression,
      $._jump_expression,
    ),

    _block_ended_expression: $ => choice(
      $.if_expression,
      $.match_expression,
      $.block_expression,
      $.block,
      $.while_expression,
      $.loop_expression,
      $.for_expression,
    ),

    _jump_expression: $ => choice(
      $.return_expression,
      $.break_expression,
      $.continue_expression,
      $.yield_expression,
      alias($._try_jump_expression, $.try_expression),
    ),

    _try_jump_expression: $ => seq(
      field('value', $._postfix_expression),
      '?',
      field('handler', choice(
        $.return_expression,
        $.break_expression,
        $.continue_expression,
      )),
    ),

    // What an operand may be: no control construct without parentheses.
    _value_expression: $ => choice(
      $.binary_expression,
      $.is_expression,
      $.unary_expression,
      $.run_expression,
      $._postfix_expression,
    ),

    _postfix_expression: $ => choice(
      $._primary_expression,
      $.call_expression,
      alias($._trailing_call, $.call_expression),
      $.index_expression,
      $.slice_expression,
      $.field_expression,
      $.cast_expression,
      $.try_expression,
      alias($._try_map_expression, $.try_expression),
      alias($._try_block_expression, $.try_expression),
    ),

    _primary_expression: $ => choice(
      $._expression_name,
      // A variable named `from` right after `return` (externals).
      alias($._from_name, $.identifier),
      $.int_literal,
      $.float_literal,
      $.char_literal,
      $.string_literal,
      $.raw_string_literal,
      $.tagged_string,
      $.boolean_literal,
      $.null,
      $.self,
      $.parenthesized_expression,
      $.array_literal,
      $.struct_literal,
      $.anonymous_struct_literal,
      $.bare_variant,
      $.bare_variant_literal,
      $.variant_constant,
      $.const_query,
    ),

    _expression_name: $ => choice($.identifier, alias('from', $.identifier), $.scoped_identifier),

    binary_expression: $ => binaryExpressions($._value_expression),

    is_expression: $ => prec.left(PREC.COMPARE, seq(
      field('value', $._value_expression),
      'is',
      field('pattern', $._is_pattern),
    )),

    _is_pattern: $ => choice(
      $.wildcard_pattern,
      $.variant_pattern,
      $.slice_pattern,
      $.bits_pattern,
      $.range_pattern,
      $.qualified_pattern,
      $._pattern_bound,
    ),

    unary_expression: $ => prec(PREC.UNARY, seq(
      field('operator', choice('-', '!', '~', '&')),
      field('operand', $._value_expression),
    )),

    // `#run f(args)`: the value f gives at compile time, as static data;
    // `#insert #run f(args)`: the expression f emits. The operand is the
    // call with what follows it (`.`, `[]`, `as`).
    run_expression: $ => prec(PREC.UNARY, choice(
      seq(
        optional(seq('#', 'insert')),
        '#',
        'run',
        field('call', $._postfix_expression),
      ),
      seq('#', 'body', '(', field('index', $._value_expression), ')'),
    )),

    // `as!` converts unchecked.
    cast_expression: $ => prec(PREC.POSTFIX, seq(
      field('value', $._postfix_expression),
      'as',
      choice(
        seq(optional('!'), field('type', $._type)),
        field('answers', $.yield_answers),
      ),
    )),

    // `e?`, `e ? X`, `e ? { e => expr }`.
    try_expression: $ => prec(PREC.POSTFIX, seq(
      field('value', $._postfix_expression),
      '?',
    )),

    _try_map_expression: $ => prec.right(PREC.POSTFIX, seq(
      field('value', $._postfix_expression),
      '?',
      field('handler', $._postfix_expression),
    )),

    _try_block_expression: $ => prec(PREC.POSTFIX, seq(
      field('value', $._postfix_expression),
      '?',
      field('handler', $.function_value),
    )),

    call_expression: $ => prec(PREC.POSTFIX, seq(
      $._callee,
      field('arguments', $.argument_list),
    )),

    // A call with a trailing function value; on a statement's spine it ends
    // the statement.
    _trailing_call: $ => prec(PREC.POSTFIX, seq(
      $._callee,
      field('arguments', $.argument_list),
      field('trailing', $.function_value),
    )),

    _callee: $ => choice(
      field('function', $._postfix_expression),
      seq(field('function', $._expression_name), field('type_arguments', $.type_arguments)),
      prec.dynamic(1, seq(field('function', $.field_expression), field('type_arguments', $.type_arguments))),
    ),

    argument_list: $ => seq('(', commaSep($._expression), ')'),

    // `{ x => … }`, `{ a, b: T => … }`, or `{ … }` with an implicit `it`.
    function_value: $ => seq(
      '{',
      optional(seq(field('parameters', $.function_value_parameters), '=>')),
      optional($._block_body),
      '}',
    ),

    function_value_parameters: $ => sep1($.function_value_parameter, ','),

    function_value_parameter: $ => seq(
      optional('var'),
      field('name', $.identifier),
      optional(seq(':', field('type', $._type))),
    ),

    index_expression: $ => prec(PREC.POSTFIX, seq(
      field('value', $._postfix_expression),
      '[',
      field('index', $._expression),
      ']',
    )),

    // `a[lo..hi]`, either bound optional; `^k` counts from the end.
    slice_expression: $ => prec(PREC.POSTFIX, seq(
      field('value', $._postfix_expression),
      '[',
      optional(field('start', $.slice_bound)),
      '..',
      optional(field('end', $.slice_bound)),
      ']',
    )),

    slice_bound: $ => seq(optional('^'), $._expression),

    field_expression: $ => prec(PREC.POSTFIX, seq(
      field('value', $._postfix_expression),
      '.',
      field('field', choice($.identifier, $.int_literal)),
    )),

    parenthesized_expression: $ => seq('(', $._expression, ')'),

    // `[a, b]`, `[v; n]`, or `[..capacity]`.
    array_literal: $ => seq(
      '[',
      optional(choice(
        commaSep1($._expression),
        seq(field('value', $._expression), ';', field('count', $._expression)),
        seq('..', field('capacity', $._expression)),
      )),
      ']',
    ),

    // `Name { … }`, `Name<T> { … }`, `Name.Variant { … }`, `Name<T>.Variant { … }`.
    struct_literal: $ => seq(
      field('name', $._expression_name),
      optional(field('type_arguments', $.type_arguments)),
      optional(seq('.', field('variant', $.identifier))),
      field('body', $.initializer_list),
    ),

    // `.{ field: val, ..base }` anonymous or target-typed structural record literal (Phase 27C P1).
    anonymous_struct_literal: $ => seq('.', field('body', $.initializer_list)),

    // `.Variant` or `.Variant { ... }` bare target-typed enum variant.
    bare_variant: $ => seq('.', field('variant', $.identifier)),

    bare_variant_literal: $ => seq(
      '.',
      field('variant', $.identifier),
      field('body', $.initializer_list),
    ),

    // `Name<T>.Variant`, a variant with no payload of a generic enum.
    variant_constant: $ => seq(
      field('name', $._expression_name),
      field('type_arguments', $.type_arguments),
      '.',
      field('variant', $.identifier),
    ),

    // A trailing `..` fills in defaults; `..base` copies omitted fields from base.
    initializer_list: $ => seq(
      '{',
      repeat(seq($._initializer, ',')),
      optional(choice(
        $._initializer,
        seq('..', optional(field('base', $._expression)), optional(',')),
      )),
      '}',
    ),

    _initializer: $ => choice(
      $.field_initializer,
      $._expression,
      $.const_for_initializer,
      $.const_if_initializer,
    ),

    field_initializer: $ => seq(field('name', choice($.identifier, alias('from', $.identifier))), ':', field('value', $._expression)),

    const_for_initializer: $ => seq($._const_for_head, field('body', $.initializer_list)),

    const_if_initializer: $ => seq(
      $._const_if_head,
      field('consequence', $.initializer_list),
      repeat(seq('else', $._const_else_if_head, field('consequence', $.initializer_list))),
      optional(seq('else', field('alternative', $.initializer_list))),
    ),

    if_expression: $ => prec.right(seq(
      'if',
      field('condition', $._expression),
      field('consequence', $.block),
      optional(seq('else', field('alternative', choice($.block, $.if_expression)))),
    )),

    match_expression: $ => seq(
      'match',
      choice(
        seq('#', field('expansion', $._qualified_name), '(', commaSep1(field('value', $._expression)), ')'),
        sep1(field('value', $._expression), ','),
      ),
      '{',
      commaSep($._match_arm),
      '}',
    ),

    _match_arm: $ => choice($.match_arm, $.const_for_arms, $.const_if_arms),

    // Arms expanded at specialization time: `const for <N, V> in variants<E> { V v => ..., }`.
    const_for_arms: $ => seq($._const_for_head, $._arm_list),

    // Arms chosen at specialization time: `const if c { V v => ..., } else { ... }`.
    const_if_arms: $ => seq(
      $._const_if_head,
      $._arm_list,
      repeat(seq('else', $._const_else_if_head, $._arm_list)),
      optional(seq('else', $._arm_list)),
    ),

    _arm_list: $ => seq('{', commaSep($._match_arm), '}'),

    match_arm: $ => seq(
      field('pattern', $._pattern),
      optional(seq('if', field('guard', $._expression))),
      '=>',
      field('value', $._expression),
    ),

    _pattern: $ => choice(
      $.wildcard_pattern,
      $.variant_pattern,
      $.pattern_list,
    ),

    wildcard_pattern: _ => '_',

    // A lone variant binding its payload: `Circle c`, `Circle &c`, `.Some(v)`, `.Some(&v)`.
    variant_pattern: $ => seq(
      optional('.'),
      field('variant', $.identifier),
      choice(
        seq(optional('&'), field('binding', $.identifier)),
        seq('(', optional('&'), field('binding', $.identifier), ')'),
      ),
    ),

    struct_pattern_body: $ => seq(
      '{',
      commaSep(choice('..', $.struct_pattern_field)),
      '}',
    ),

    struct_pattern_field: $ => seq(
      optional('&'),
      field('name', $.identifier),
      optional(seq(':', field('pattern', $.nested_pattern))),
    ),

    slice_pattern: $ => seq(
      '[',
      commaSep(choice(
        seq('..', optional(field('rest', $.identifier))),
        $.nested_pattern,
      )),
      ']',
    ),

    bits_pattern: $ => seq(
      '#',
      'bits',
      '(',
      commaSep($.bits_pattern_field),
      ')',
    ),

    bits_pattern_field: $ => choice(
      seq('..', optional(field('rest', $.identifier))),
      seq(
        field('name', $.identifier),
        ':',
        field('spec', choice($.identifier, $.primitive_type)),
        optional(seq('(', field('length', choice($.identifier, $.int_literal)), ')')),
        optional(choice(
          seq('is', field('pattern', $.nested_pattern)),
          seq('==', field('pattern', $._pattern_bound)),
        )),
      ),
    ),

    // Left-factored nested pattern (used inside `{ ... }`, `[ ... ]`, `#bits(...)`, and `(...)`).
    nested_pattern: $ => choice(
      $.wildcard_pattern,
      $.slice_pattern,
      $.bits_pattern,
      seq('&', $.identifier),
      seq(
        '.',
        choice(
          $.struct_pattern_body,
          seq($.identifier, optional(choice(
            $.struct_pattern_body,
            seq('(', commaSep($.nested_pattern), ')'),
          ))),
        ),
      ),
      seq(
        $._expression_name,
        optional(seq('.', $.identifier)),
        optional(choice(
          $.struct_pattern_body,
          seq('(', commaSep($.nested_pattern), ')'),
        )),
      ),
      $.int_literal,
      $.char_literal,
      $.string_literal,
      $.boolean_literal,
      $.negative_pattern,
      prec.left(1, seq($.nested_pattern, '|', $.nested_pattern)),
    ),

    qualified_pattern: $ => seq($._expression_name, '.', field('variant', $.identifier)),

    // Top-level pattern in `match` arms (preserves `HEAD` corpus AST for `_`, `variant_pattern`,
    // `range_pattern`, `_pattern_bound`, while supporting rich struct/slice/#bits/extractor/OR/multi-scrutinee).
    rich_pattern: $ => choice(
      $.slice_pattern,
      $.bits_pattern,
      seq('.', $.struct_pattern_body),
      seq('.', $.identifier, $.struct_pattern_body),
      seq($.qualified_pattern, optional(choice(
        $.struct_pattern_body,
        seq('(', commaSep($.nested_pattern), ')'),
      ))),
      seq($._expression_name, $.struct_pattern_body),
      seq(optional('.'), $.identifier, '(', optional(seq($.nested_pattern, ',', commaSep1($.nested_pattern))), ')'),
    ),

    _match_pat_elem: $ => choice(
      $.rich_pattern,
      $.range_pattern,
      $._pattern_bound,
    ),

    or_pattern: $ => seq($._match_pat_elem, repeat1(seq('|', $._match_pat_elem))),

    // Variants, constants, literals, ranges, and rich multi-scrutinee / nested patterns.
    pattern_list: $ => choice(
      $.or_pattern,
      $._match_pat_elem,
      seq(
        choice($.wildcard_pattern, $.or_pattern, $._match_pat_elem),
        ',',
        sep1(choice($.wildcard_pattern, $.or_pattern, $._match_pat_elem), ','),
      ),
    ),

    range_pattern: $ => seq(
      field('start', $._pattern_bound),
      choice('..', '..='),
      field('end', $._pattern_bound),
    ),

    _pattern_bound: $ => choice(
      $._expression_name,
      seq('.', $.identifier),
      $.int_literal,
      $.char_literal,
      $.string_literal,
      $.boolean_literal,
      $.negative_pattern,
    ),

    negative_pattern: $ => seq('-', choice($._expression_name, $.int_literal, $.char_literal)),

    block_expression: $ => seq('block', field('body', $.block)),

    while_expression: $ => seq(
      'while',
      field('condition', $._expression),
      repeat($.invariant_clause),
      field('body', $.block),
    ),

    loop_expression: $ => seq('loop', repeat($.invariant_clause), field('body', $.block)),

    // Checked at the start of every iteration; a keyword only there.
    invariant_clause: $ => seq('invariant', field('condition', $._expression)),

    // `simd for`: iterations independent of each other; `par for`: the same,
    // run on the thread pool. `par` is a name elsewhere, so the two words are
    // one token (nothing but white space between them).
    _for_kw: $ => choice(
      'for',
      seq('simd', 'for'),
      alias(token(seq('par', /\s+/, 'for')), 'par for'),
      alias(token(seq('par', /\s+/, 'simd', /\s+/, 'for')), 'par simd for'),
    ),

    _for_binder: $ => choice(
      seq(field('name', $.identifier), optional($.destr_body)),
      $.destr_anon,
    ),

    _for_index: $ => seq(
      ',',
      field('index', $.identifier),
      optional(seq(':', field('index_type', $._type_no_index))),
    ),

    _for_reduce: $ => seq(
      'reduce',
      '(',
      field('reduce_op', choice('+', '*', '&', '|', '^', 'min', 'max')),
      ')',
    ),

    for_expression: $ => seq(
      optional(alias($.identifier, 'par')),
      optional('simd'),
      'for',
      optional('&'),
      $._for_binder,
      optional(seq(':', field('type', $._type_no_index))),
      optional($._for_index),
      'in',
      field('iterable', choice($._expression, $.range_expression)),
      optional($._for_reduce),
      repeat($.invariant_clause),
      field('body', $.block),
    ),

    range_expression: $ => seq(
      field('start', $._expression),
      '..',
      field('end', $._expression),
    ),

    // `return a, b from f` returns from the enclosing function f.
    return_expression: $ => prec.right(seq(
      'return',
      optional(choice(
        seq(alias($._return_from, 'from'), field('target', $._qualified_name)),
        seq(
          sep1($._expression, ','),
          optional(seq('from', field('target', $._qualified_name))),
        ),
      )),
    )),

    break_expression: $ => prec.right(seq('break', optional($._expression))),

    // `yield w as (A, B)` suspends a coroutine. The `as` after its value
    // names the variants it takes as its answer, which the compiler reads
    // as the yield's and this grammar as a cast of the value: one name
    // is a type to it, and a list is `yield_answers`.
    yield_expression: $ => prec.right(seq(
      'yield',
      optional(choice(
        field('value', $._expression),
        seq('as', field('answers', choice($.identifier, $.yield_answers))),
      )),
    )),

    yield_answers: $ => seq('(', $.identifier, ',', commaSep($.identifier), ')'),

    continue_expression: _ => 'continue',

    // --- Terminals ---

    identifier: _ => /[A-Za-z_][A-Za-z0-9_]*/,

    int_literal: _ => token(choice(
      /[0-9]+(_[0-9]+)*/,
      /0[xX][0-9a-fA-F]+(_[0-9a-fA-F]+)*/,
    )),

    // A `.` starts a fraction only when a digit follows, so `1..2` is a range.

    float_literal: _ => token(choice(
      /[0-9]+(_[0-9]+)*\.[0-9]+(_[0-9]+)*([eE][+-]?[0-9]+(_[0-9]+)*)?/,
      /[0-9]+(_[0-9]+)*[eE][+-]?[0-9]+(_[0-9]+)*/,
      /0[xX][0-9a-fA-F]+(_[0-9a-fA-F]+)*(\.[0-9a-fA-F]+(_[0-9a-fA-F]+)*)?[pP][+-]?[0-9]+(_[0-9]+)*/,
    )),

    // An integer constant.
    char_literal: _ => token(seq(
      '\'',
      choice(/[^'\\\r\n]/, /\\[ntr0\\"']/, /\\x[0-9a-fA-F]{2}/),
      '\'',
    )),

    _str_hole_spec: $ => choice(
      seq(
        choice($.int_literal, $.char_literal, $.negative_pattern),
        choice('..', '..='),
        choice($.int_literal, $.char_literal, $.negative_pattern),
      ),
      $._type,
    ),

    string_literal: $ => seq(
      '"',
      repeat(choice(
        alias(token.immediate(prec(1, /[^"\\\r\n$]+/)), $.string_content),
        alias(token.immediate(prec(2, '$${')), $.escape_sequence),
        seq(token.immediate('${'), $._expression, optional(seq(':', $._str_hole_spec)), '}'),
        alias(token.immediate('$'), $.string_content),
        $.escape_sequence,
      )),
      token.immediate('"'),
    ),

    escape_sequence: _ => token.immediate(seq(
      '\\',
      choice(/[ntr0\\"']/, /x[0-9a-fA-F]{2}/),
    )),

    // No escapes; the next `"""` ends it, on one line or across several.
    raw_string_literal: _ => token(seq(
      '"""',
      repeat(choice(/[^"]/, /"[^"]/, /""[^"]/)),
      '"""',
    )),

    // Tagged multi-line or single-line DSL literal (`html"""...${x}..."""`, `sh"cmd ${x}"`).
    tagged_string: $ => choice(
      seq(
        field('tag', $.identifier),
        token.immediate(prec(2, '"""')),
        repeat(choice(
          $.tagged_string_content,
          $.tagged_interpolation,
        )),
        token.immediate('"""'),
      ),
      seq(
        field('tag', $.identifier),
        token.immediate(prec(2, '"')),
        repeat(choice(
          $.tagged_single_content,
          $.escape_sequence,
          $.tagged_interpolation,
        )),
        token.immediate('"'),
      ),
    ),

    tagged_single_content: _ => token.immediate(prec(1, choice(
      repeat1(choice(
        '$${',
        /[^"$\\\r\n]+/,
        /\$[^{$"\\\r\n]/,
      )),
      '$',
    ))),

    tagged_string_content: _ => token.immediate(prec(1, choice(
      repeat1(choice(
        '$${',
        /[^"$]+/,
        /"[^"]/,
        /""[^"]/,
        /\$[^{$"]/,
      )),
      '$',
    ))),

    tagged_interpolation: $ => seq(
      token.immediate(prec(2, '${')),
      optional('='),
      field('expression', $._expression),
      '}',
    ),

    boolean_literal: _ => choice('true', 'false'),

    null: _ => 'null',

    self: _ => 'self',

    line_comment: _ => token(seq('//', /[^\n]*/)),
  },
});
