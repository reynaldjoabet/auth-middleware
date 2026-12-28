package auth
package revocation

import java.time.Instant

import scala.concurrent.duration.*

import cats.effect.IO

import munit.CatsEffectSuite

class InvalidationStoreSpec extends CatsEffectSuite {

  private def fresh(maxStaleness: FiniteDuration = 1.minute, margin: FiniteDuration = 5.minutes) =
    InvalidationStore[IO](1.hour, maxStaleness, margin).flatTap(_.markFresh(Instant.now()))

  private def cutoff(
      invalidationStore: InvalidationStore[IO],
      subject: String
  ): IO[Option[Instant]] =
    invalidationStore.subjects.get.revokedBefore(subject)

  test("before the first catch-up it answers nothing and is not ready") {
    InvalidationStore[IO](1.hour, 1.minute).flatMap { invalidationStore =>
      for {
        ready  <- invalidationStore.isReady
        answer <- invalidationStore.isRevoked("x").attempt
      } yield {
        assert(!ready)
        assert(answer.left.exists(_.isInstanceOf[InvalidationCopy.NotCurrent]), answer.toString)
      }
    }
  }

  test("past max-staleness it fails closed again") {
    for {
      invalidationStore <- InvalidationStore[IO](1.hour, maxStaleness = 100.millis)
      _                 <- invalidationStore.markFresh(Instant.now().minusSeconds(1))
      ready             <- invalidationStore.isReady
      answer            <- invalidationStore.isRevoked("x").attempt
    } yield {
      assert(!ready)
      assert(answer.isLeft)
    }
  }

  test("marking fresh never moves backwards") {
    for {
      invalidationStore <- InvalidationStore[IO](1.hour, maxStaleness = 1.second)
      _                 <- invalidationStore.markFresh(Instant.now())
      _                 <- invalidationStore.markFresh(Instant.now().minusSeconds(60))
      ready             <- invalidationStore.isReady
    } yield assert(ready)
  }

  test("a revoked jti is revoked; others are not") {
    for {
      invalidationStore <- fresh()
      _                 <- invalidationStore.record(TokenInvalidation.Token("a", Instant.now().plusSeconds(60)))
      revoked           <- invalidationStore.isRevoked("a")
      other             <- invalidationStore.isRevoked("b")
    } yield {
      assert(revoked)
      assert(!other)
    }
  }

  test("the latest subject cut-off wins, in whatever order they arrive") {
    val (early, late) =
      (Instant.parse("2026-10-01T09:00:00Z"), Instant.parse("2026-10-01T10:00:00Z"))
    for {
      invalidationStore <- fresh()
      _                 <- invalidationStore.record(TokenInvalidation.Subject("u", late, None))
      _                 <- invalidationStore.record(TokenInvalidation.Subject("u", early, None))
      _                 <- invalidationStore.record(TokenInvalidation.Subject("u", late, None))
      found             <- cutoff(invalidationStore, "u")
      none              <- cutoff(invalidationStore, "v")
    } yield {
      assertEquals(found, Some(late))
      assertEquals(none, None)
    }
  }

  test("entries go once their tokens have expired") {
    for {
      invalidationStore <- fresh(margin = Duration.Zero)
      _                 <- invalidationStore.record(TokenInvalidation.Token("t", Instant.now().plusMillis(50)))
      before            <- invalidationStore.isRevoked("t")
      _                 <- IO.sleep(150.millis)
      after             <- invalidationStore.isRevoked("t")
    } yield {
      assert(before)
      assert(!after)
    }
  }

}
