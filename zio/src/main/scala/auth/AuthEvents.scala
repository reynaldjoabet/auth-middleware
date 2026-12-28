package auth

import zio.*

/**
  * Authentication outcomes to logs and to the counters of [[AuthTelemetry]] — the ZIO counterpart
  * of the http4s service's `AuthEvents.slf4j`: successes at DEBUG, rejections at INFO and
  * availability errors at ERROR, the last two each capped at `maxLinesPerSecond` by the shared
  * [[auth.LogRateLimiter]]. The details are annotations, next to those the caller has set.
  */
final class AuthEvents(
    telemetry: AuthTelemetry = AuthTelemetry.noop,
    maxLinesPerSecond: Int = 100
) {

  private val rejected = new LogRateLimiter(maxLinesPerSecond)
  private val errors   = new LogRateLimiter(maxLinesPerSecond)

  def authSucceeded(context: AuthContext): UIO[Unit] =
    telemetry.recordDecision("success") *>
      whenDebug(
        ZIO.logDebug("Authentication succeeded") @@ LogContext.details("context" -> context)
      )

  def authFailed(authError: AuthError, detail: String): UIO[Unit] = {
    val outcome = outcomeCode(authError)
    telemetry.recordDecision(outcome) *> (authError match {
      case AuthError.ValidationUnavailable =>
        limited(errors)(suppressed =>
          ZIO.logError("Token validation unavailable") @@
            LogContext.details(("outcome" -> outcome) :: ("detail" -> detail) :: suppressed*)
        )
      case other =>
        limited(rejected)(suppressed =>
          ZIO.logInfo("Authentication rejected") @@
            LogContext.details(
              ("outcome" -> outcome) :: ("error" -> other) :: ("detail" -> detail) :: suppressed*
            )
        )
    })
  }

  /**
    * A challenge such as `use_dpop_nonce`: routine, so at DEBUG, and only its stable code, because
    * the error itself carries the nonce.
    */
  def challengeIssued(authError: AuthError, detail: String): UIO[Unit] = {
    val outcome = outcomeCode(authError)
    telemetry.recordChallenge(outcome) *> whenDebug(
      ZIO.logDebug("Challenge issued") @@ LogContext.details(
        "outcome" -> outcome,
        "detail"  -> detail
      )
    )
  }

  // On the path of every request, and annotations are rendered even for a line
  // that is not written, so a disabled level costs one check instead.
  private def whenDebug(line: => UIO[Unit]): UIO[Unit] =
    ZIO.suspendSucceed(if (Logging.debugEnabled) line else ZIO.unit)

  // `log` gets how many similar lines the previous second dropped, if any.
  private def limited(
      limiter: LogRateLimiter
  )(log: List[(String, Any)] => UIO[Unit]): UIO[Unit] =
    ZIO.succeed(limiter.tryAcquire()).flatMap {
      case Some(0L)      => log(Nil)
      case Some(dropped) => log(List("suppressed" -> dropped))
      case None          => ZIO.unit
    }

}
