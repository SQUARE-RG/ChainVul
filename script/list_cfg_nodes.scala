val targetStart = {{line_start}}
val targetEnd = {{line_end}}
val filename = "{{filename}}"
def propToInt(v: Any): Option[Int] = {
  if (v == null) None
  else v match {
    case i: java.lang.Integer => Some(i.intValue())
    case s: String =>
      try Some(s.toInt) catch { case _: Exception => None }
    case _ => None
  }
}
val nodes = cpg.cfgNode.filter { n =>
    val lnVal = Option(n.property("LINE_NUMBER")).orElse(Option(n.property("lineNumber")))
    val lnEndVal = Option(n.property("LINE_NUMBER_END")).orElse(Option(n.property("lineNumberEnd")))
    val lnOpt = lnVal.flatMap(propToInt)
    val lnEndOpt = lnEndVal.flatMap(propToInt)
    val ln = lnOpt.getOrElse(Int.MinValue)
    val numLines = Option(n.code).map(_.split("\\r?\\n").length).getOrElse(0)
    val lnEnd = lnEndOpt.getOrElse(ln + numLines)
    val fileMatches = try { n.file.name.toList.contains(filename) } catch { case _: Throwable => false }
    targetStart <= lnEnd && ln <= targetEnd && fileMatches
}
val ret = nodes.toJson
