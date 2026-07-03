val targetStart = {{line_start}}  
val targetEnd = {{line_end}}  
val filename = "{{filename}}"  

/*
def propToInt(v: Any): Option[Int] = {  
  if (v == null) None  
  else v match {  
    case i: java.lang.Integer => Some(i.intValue())  
    case s: String =>  
      try Some(s.toInt) catch { case _: Exception => None }  
    case _ => None  
  }  
} 
*/ 

def propToInt(v: Any): Option[Int] = {
  import scala.util.Try

  if (v == null) None
  else v match {
    case n: java.lang.Number => Some(n.intValue())
    case s: java.lang.String => Try(Integer.parseInt(s)).toOption
    case _ => None
  }
}

val funcNodes = cpg.method.filter { n =>  
    val lnVal = Option(n.property("LINE_NUMBER")).orElse(Option(n.property("lineNumber")))  
    val lnEndVal = Option(n.property("LINE_NUMBER_END")).orElse(Option(n.property("lineNumberEnd")))  
    val lnOpt = lnVal.flatMap(propToInt)  
    val lnEndOpt = lnEndVal.flatMap(propToInt)  
    val ln = lnOpt.getOrElse(Int.MinValue)  
    val numLines = Option(n.code).map(_.split("\\r?\\n").length).getOrElse(0)  
    val lnEnd = lnEndOpt.getOrElse(ln + numLines)  
    val fileMatches = try { n.file.name.toList.contains(filename) } catch { case _: Throwable => false }  
    val fnName = n.name
    targetStart <= lnEnd && ln <= targetEnd && fileMatches && fnName != "<global>"
}.distinct

val ret = funcNodes.toJson