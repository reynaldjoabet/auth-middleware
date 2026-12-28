package auth

import java.time.Instant

import scala.concurrent.duration.DurationInt

import auth.revocation.{InvalidationStore, TokenInvalidation}
import zio.test.*

/**
  * Revocation by subject, and by a copy of the invalidations that may be incomplete.
  */
object RevocationSpec extends ZIOSpecDefault {

  import TestTokens.*

  private def outcome(result: Either[AuthError, AuthContext]): String =
    result.fold(outcomeCode, _ => "success")

  private def validator(invalidationStore: InvalidationStore) =
    new AccessTokenValidator(config, keySource, invalidationStore, new AuthEvents())

  def spec = suite("Revocation")(
    test(
      "a token issued before its subject's cut-off is refused; another subject's doesn't count"
    ) {
      val token = sign(claims())
      for {
        _                 <- TestClock.setTime(Instant.now())
        invalidationStore <- InvalidationStore.make(1.hour, 30.seconds)
        _                 <- invalidationStore.markFresh(Instant.now())
        accepted          <- validator(invalidationStore).validate(token)
        subject            = accepted.toOption.map(_.subject.value).getOrElse("none")
        _                 <-
          invalidationStore.record(TokenInvalidation.Subject("someone-else", Instant.now(), None))
        other <- validator(invalidationStore).validate(token)
        _     <- invalidationStore.record(
               TokenInvalidation.Subject(subject, Instant.now().minusSeconds(7200), None)
             )
        earlier <- validator(invalidationStore).validate(token)
        _       <- invalidationStore.record(TokenInvalidation.Subject(subject, Instant.now(), None))
        refused <- validator(invalidationStore).validate(token)
      } yield assertTrue(
        accepted.isRight,
        other.isRight,
        earlier.isRight,
        refused.left.toOption.exists {
          case AuthError.InvalidToken.Revoked => true
          case _                              => false
        }
      )
    },
    test("before the feed has caught up, and once it is stale, nothing is accepted") {
      val token = sign(claims())
      for {
        _                 <- TestClock.setTime(Instant.now())
        invalidationStore <- InvalidationStore.make(1.hour, 30.seconds)
        before            <- validator(invalidationStore).validate(token)
        _                 <- invalidationStore.markFresh(Instant.now())
        fresh             <- validator(invalidationStore).validate(token)
        _                 <- TestClock.adjust(zio.Duration.fromSeconds(40))
        stale             <- validator(invalidationStore).validate(token)
      } yield assertTrue(
        outcome(before) == outcomeCode(AuthError.ValidationUnavailable),
        fresh.isRight,
        outcome(stale) == outcomeCode(AuthError.ValidationUnavailable)
      )
    }
  )

}
