// Fetch class/struct/type (typedef) definitions by name

val ret = cpg.typeDecl
  .filter(t => t.name == "{{name}}" {{file_filter}})
  .map(t => (t.name, t.fullName, t.filename, t.ast.id.l))
  .toJson
