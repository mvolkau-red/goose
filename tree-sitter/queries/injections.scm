; Language injections for tagged multi-line DSL literals (`tag"""..."""` / `#tag"""..."""`).
; `injection.combined` stitches segments across `${...}` holes so the injected grammar
; parses the full embedded document cleanly.

((tagged_string
  tag: (identifier) @_tag
  (tagged_string_content) @injection.content)
 (#eq? @_tag "sql")
 (#set! injection.language "sql")
 (#set! injection.combined))

((tagged_string
  tag: (identifier) @_tag
  (tagged_string_content) @injection.content)
 (#eq? @_tag "html")
 (#set! injection.language "html")
 (#set! injection.combined))

((tagged_string
  tag: (identifier) @_tag
  (tagged_string_content) @injection.content)
 (#eq? @_tag "regex")
 (#set! injection.language "regex")
 (#set! injection.combined))

((tagged_string
  tag: (identifier) @_tag
  (tagged_string_content) @injection.content)
 (#eq? @_tag "tla")
 (#set! injection.language "tlaplus")
 (#set! injection.combined))

((tagged_string
  tag: (identifier) @_tag
  (tagged_string_content) @injection.content)
 (#eq? @_tag "glsl")
 (#set! injection.language "glsl")
 (#set! injection.combined))

((tagged_string
  tag: (identifier) @_tag
  (tagged_string_content) @injection.content)
 (#eq? @_tag "wgsl")
 (#set! injection.language "wgsl")
 (#set! injection.combined))

; A raw string whose text looks like the start of GLSL (a layout qualifier or
; the entry point) is handed to the editor's GLSL grammar. The captured text
; includes the """ delimiters; Neovim can trim them with #offset!.
((raw_string_literal) @injection.content
 (#match? @injection.content "[^a-z_]layout *[(]|void +main *[(]")
 (#set! injection.language "glsl"))
