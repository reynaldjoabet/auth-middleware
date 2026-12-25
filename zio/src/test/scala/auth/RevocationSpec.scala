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

  private def validator(store: InvalidationStore) =
    new AccessTokenValidator(config, keySource, store, new AuthEvents())

  def spec = suite("Revocation")(
    test(
      "a token issued before its subject's cut-off is refused; another subject's doesn't count"
    ) {
      val token = sign(claims())
      for {
        _        <- TestClock.setTime(Instant.now())
        store    <- InvalidationStore.make(1.hour, 30.seconds)
        _        <- store.markFresh(Instant.now())
        accepted <- validator(store).validate(token)
        subject   = accepted.toOption.map(_.subject.value).getOrElse("none")
        _        <- store(TokenInvalidation.Subject("someone-else", Instant.now(), None))
        other    <- validator(store).validate(token)
        _        <- store(TokenInvalidation.Subject(subject, Instant.now().minusSeconds(7200), None))
        earlier  <- validator(store).validate(token)
        _        <- store(TokenInvalidation.Subject(subject, Instant.now(), None))
        refused  <- validator(store).validate(token)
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
        _      <- TestClock.setTime(Instant.now())
        store  <- InvalidationStore.make(1.hour, 30.seconds)
        before <- validator(store).validate(token)
        _      <- store.markFresh(Instant.now())
        fresh  <- validator(store).validate(token)
        _      <- TestClock.adjust(zio.Duration.fromSeconds(40))
        stale  <- validator(store).validate(token)
      } yield assertTrue(
        outcome(before) == outcomeCode(AuthError.ValidationUnavailable),
        fresh.isRight,
        outcome(stale) == outcomeCode(AuthError.ValidationUnavailable)
      )
    }
  )

}
