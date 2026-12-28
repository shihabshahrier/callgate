### Security

- A tool schema holds at most 4,096 objects and arrays, counted before callgate compiles it, and
  a value is checked against it only while its depth times that count is at most 65,536. Every
  schema is compiled and checked on threads with a 256 MiB stack, never on tokio's. A schema
  built to overflow the stack (a long `$ref` chain, or nesting around each `$ref`) used to
  abort `serve`. Schemas compile once each; `callgate tools list`, `diff` and `accept` show a
  refused schema, and a refused schema's stub says why (#334). Until #347, a schema can
  still make a compile or check take unbounded time and memory inside these bounds.
