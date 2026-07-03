val ret = cpg.file.name("{{file_path}}").ast.l.map(m => (m.id, m.lineNumber, m.columnNumber)).toJson
