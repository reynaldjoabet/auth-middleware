package auth

import zio.{Chunk, LogLevel, UIO}
import zio.test.*

/**
  * The log lines of authentication outcomes.
  */
object AuthEventsSpec extends ZIOSpecDefault {

  private given CanEqual[LogLevel, LogLevel] = CanEqual.derived

  private def lines(log: UIO[Unit]): UIO[Chunk[ZTestLogger.LogEntry]] =
    (log *> ZTestLogger.logOutput).provideLayer(ZTestLogger.default)

  def spec: Spec[Any, Any] = suite("AuthEvents")(
    test("a rejection has a constant message, and its details and the caller's as annotations") {
      lines(
        new AuthEvents().authFailed(AuthError.InvalidToken.Revoked, "jti 1 is denylisted") @@
          LogContext.details("requestId" -> "r-1")
      ).map(logged =>
        assertTrue(
          logged.map(_.message()) == Chunk("Authentication rejected"),
          logged.map(_.logLevel) == Chunk(LogLevel.Info),
          logged.head.annotations == Map(
            "outcome"   -> outcomeCode(AuthError.InvalidToken.Revoked),
            "error"     -> AuthError.InvalidToken.Revoked.toString,
            "detail"    -> "jti 1 is denylisted",
            "requestId" -> "r-1"
          )
        )
      )
    },
    test("an availability problem is an error") {
      lines(new AuthEvents().authFailed(AuthError.ValidationUnavailable, "stalled")).map(logged =>
        assertTrue(
          logged.map(_.message()) == Chunk("Token validation unavailable"),
          logged.map(_.logLevel) == Chunk(LogLevel.Error),
          logged.head.annotations.get("detail").contains("stalled")
        )
      )
    },
    test("rejections over the limit are not logged, and don't use up the limit of errors") {
      val authEvents = new AuthEvents(maxLinesPerSecond = 2)
      lines(
        authEvents.authFailed(AuthError.MissingToken, "none").repeatN(9) *>
          authEvents.authFailed(AuthError.ValidationUnavailable, "stalled")
      ).map(logged =>
        assertTrue(
          logged.count(_.logLevel == LogLevel.Info) == 2,
          logged.count(_.logLevel == LogLevel.Error) == 1
        )
      )
    }
  )

}
