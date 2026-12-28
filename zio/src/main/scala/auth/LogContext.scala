package auth

import zio.ZIOAspect

/**
  * Details of a log line as key/value annotations, so that the message stays a constant sentence
  * and lines can be searched and grouped by key.
  */
object LogContext {

  def details(pairs: (String, Any)*): ZIOAspect[Nothing, Any, Nothing, Any, Nothing, Any] =
    ZIOAspect.annotated(pairs.map((key, value) => key -> value.toString)*)

}
