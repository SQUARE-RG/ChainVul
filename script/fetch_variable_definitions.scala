// Fetch variable definitions by name

val ret = cpg.local.filter(c => c.name == "{{name}}" {{file_filter}}).map(c => (c.name, c.location.filename, c.id)).toJson
