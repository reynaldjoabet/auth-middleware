package auth
package dpop

import java.time.Instant

import scala.concurrent.duration.*

import munit.FunSuite

/**
  * When [[StatelessNonces.next]] replaces a nonce. What [[StatelessNonces.check]] refuses is
  * covered by the services' own specs and [[Conformance]].
  */
class StatelessNoncesSpec extends FunSuite {

  private val key    = StatelessNonces.randomKey()
  private val nonces = new StatelessNonces(key, lifetime = 5.minutes)
  private val start  = Instant.parse("2026-01-01T00:00:00Z")

  private def at(seconds: Long): Instant = start.plusSeconds(seconds)

  private val made: Option[String] = Some(nonces.create(start).value)

  test("a client keeps its nonce until half the lifetime") {
    assertEquals(nonces.next(made, at(0)), None)
    assertEquals(nonces.next(made, at(149)), None)
  }

  test("from half the lifetime it gets a new one, which is accepted when the old one has expired") {
    val renewed = nonces.next(made, at(150)).map(_.value: String)
    assert(renewed.isDefined)
    assertEquals(nonces.check(made, at(150)), NonceValidationResult.Valid)
    assertEquals(nonces.check(made, at(301)), NonceValidationResult.Invalid)
    assertEquals(nonces.check(renewed, at(301)), NonceValidationResult.Valid)
  }

  test("a client without an acceptable nonce gets a new one") {
    val foreign: Option[String] =
      Some(new StatelessNonces(StatelessNonces.randomKey()).create(start).value)
    assert(nonces.next(None, at(0)).isDefined, "none")
    assert(nonces.next(made, at(301)).isDefined, "expired")
    assert(nonces.next(foreign, at(0)).isDefined, "made with another key")
    assert(nonces.next(Some("forged"), at(0)).isDefined, "forged")
    assert(nonces.next(made, at(-6)).isDefined, "too far in the future")
  }

  test("a nonce from a node whose clock is slightly ahead is kept") {
    assertEquals(nonces.next(made, at(-5)), None)
  }

  test("a nonce made with a previous key is kept until half the lifetime too") {
    val rotatedStatelessNonces =
      new StatelessNonces(StatelessNonces.randomKey(), List(key), lifetime = 5.minutes)
    assertEquals(rotatedStatelessNonces.next(made, at(149)), None)
    assert(rotatedStatelessNonces.next(made, at(150)).isDefined)
  }

}
