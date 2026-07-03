// Scala script for Joern: find_call_sites

val ret = cpg.call
.filter(c => c.methodFullName.contains("{{name}}") {{file_filter}})
.filterNot(_.name.startsWith("<operator>"))
.map(c => (c.name, c.methodFullName, c.lineNumber, c.location.filename))
.dedup
.toJson
