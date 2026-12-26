package auth

import scribe.writer.CacheWriter
import zio.{Cause, UIO, ZIO}
import zio.test.*

/**
  * What [[Logging.zioLogger]] writes for the causes ZIO hands it.
  */
object LoggingSpec extends ZIOSpecDefault {

  private enum LoadError {
    case Unreachable(host: String)
  }

  // The text of the one line `log` writes, without the console format.
  private def written(log: UIO[Unit]): UIO[String] =
    ZIO.suspendSucceed {
      val lines = new CacheWriter()
      // The logger is named after the class that logs, which is this one.
      val _ =
        scribe.Logger("auth.LoggingSpec").clearHandlers().withHandler(writer = lines).replace()
      log
        .provideLayer(Logging.layer)
        .as(lines.records.map(_.logOutput.plainText).mkString("\n---\n"))
    }

  def spec: Spec[Any, Any] = suite("Logging")(
    test("a failure that is not a Throwable is written") {
      written(ZIO.logErrorCause("Not loaded", Cause.fail(LoadError.Unreachable("db")))).map(text =>
        assertTrue(text.startsWith("Not loaded"), text.contains("Unreachable(db)"))
      )
    },
    test("a Throwable is written with what caused it") {
      val error = new IllegalStateException("outer", new RuntimeException("inner"))
      written(ZIO.logErrorCause("Not loaded", Cause.fail(error))).map(text =>
        assertTrue(text.contains("outer"), text.contains("inner"))
      )
    },
    test("a defect and an interruption are written") {
      for {
        defect      <- written(ZIO.logErrorCause("Crashed", Cause.die(new RuntimeException("bug"))))
        fiberId     <- ZIO.fiberId
        interrupted <- written(ZIO.logErrorCause("Stopped", Cause.interrupt(fiberId)))
      } yield assertTrue(defect.contains("bug"), interrupted.contains("Interrupted by"))
    },
    test("a line without a cause is only its message") {
      written(ZIO.logInfo("Started")).map(text => assertTrue(text == "Started"))
    }
  ) @@ TestAspect.sequential // they share one scribe logger

}
