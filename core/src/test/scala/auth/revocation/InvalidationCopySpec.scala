package auth
package revocation

import java.time.Instant

import scala.concurrent.duration.*

import munit.FunSuite

class InvalidationCopySpec extends FunSuite {

  private val now = Instant.now()

  private def revokedToken(): InvalidationCopy = {
    val copy = new InvalidationCopy(1.hour, maxStaleness = 30.seconds)
    copy.record(TokenInvalidation.Token("a", now.plusSeconds(60)))
    copy.record(TokenInvalidation.Subject("u", now, None))
    copy
  }

  test("refuses to answer before the first catch-up, even about a token it knows") {
    val copy = revokedToken()
    assert(!copy.isReady(now))
    assert(copy.isRevoked("a", now).isLeft)
    assert(copy.revokedBefore("u", now).isLeft)
  }

  test("answers up to max-staleness after the last confirmation, and not past it") {
    val copy = revokedToken()
    copy.markFresh(now)
    val (atLimit, past) = (now.plusSeconds(30), now.plusSeconds(31))
    assertEquals(copy.isRevoked("a", atLimit), Right(true))
    assertEquals(copy.isRevoked("b", atLimit), Right(false))
    assertEquals(copy.revokedBefore("u", atLimit), Right(Some(now)))
    assert(copy.isReady(atLimit))
    assert(copy.isRevoked("a", past).isLeft)
    assert(copy.revokedBefore("u", past).isLeft)
    assert(!copy.isReady(past))
  }

  test("a token issued in the cut-off's second counts as revoked; the next second does not") {
    val before = Instant.parse("2026-10-01T10:05:00.600Z")
    assert(SubjectCutoff.covers(before, Some(Instant.parse("2026-10-01T10:04:59Z"))))
    assert(SubjectCutoff.covers(before, Some(Instant.parse("2026-10-01T10:05:00Z"))))
    assert(!SubjectCutoff.covers(before, Some(Instant.parse("2026-10-01T10:05:01Z"))))
    assert(SubjectCutoff.covers(before, None), "no iat: its age cannot be shown")
  }

}
