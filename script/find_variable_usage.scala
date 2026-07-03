// Scala script for Joern: fetch_variable_usage
// Fetch identifier usages (grouped by filename) and return AST node ids for context

val ret = cpg.identifier
  .filter(u => u.name == "{{name}}" {{file_filter}})
  .map(u => (u.name, u.location.filename, u.ast.id.l))
  .dedup
  .toJson
