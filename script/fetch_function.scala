val ret = cpg.method
.filter(m => m.code != "<empty>" 
        && m.code != "<global>" {{file_filter}}
        && m.fullName.contains("{{name}}"))
.map(m => (m.lineNumber, m.columnNumber, m.lineNumberEnd, m.columnNumberEnd, m.name, m.fullName, m.filename))
.toJson
