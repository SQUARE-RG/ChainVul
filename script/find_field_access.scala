// Scala script for Joern: fetch_field_access
// Find member/field access usages like `.x` or `->x` and return code, filename, line and ast node ids

val ret = cpg.fieldAccess
  .filter(f => (f.code.contains("." + "{{name}}") || f.code.contains("->" + "{{name}}")) {{file_filter}})
  .map(f => (f.code, f.location.filename, f.lineNumber, f.ast.id.l))
  .dedup
  .toJson
