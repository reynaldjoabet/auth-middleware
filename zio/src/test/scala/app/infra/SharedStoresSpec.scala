package app.infra

import java.util.UUID

import scala.concurrent.duration.{DurationInt, FiniteDuration}

import app.infra.postgres.PostgresFixture
import sage.commands.{Commands, SetExpiry}
import zio.{Scope, Task, ZIO}
import zio.test.*

/**
  * What the auth code relies on, asked of each backend: a value is used once, however many nodes
  * try at the same moment, and an expired one is as good as absent.
  */
object SharedStoresSpec extends ZIOSpecDefault {

  /**
    * @param revoke
    *   the token service's side, which this service only reads
    */
  private final case class Backend(
      stores: SharedStores,
      revoke: (String, FiniteDuration) => Task[Unit]
  )

  private def redis: ZIO[Scope, Throwable, Backend] =
    TestServers.redis.map(client =>
      Backend(
        SharedStores.redis(client, 5.seconds),
        (jti, ttl) => client.run(Commands.set(s"revoked:jti:$jti", "1", SetExpiry.In(ttl))).unit
      )
    )

  private def postgres: ZIO[Scope, Throwable, Backend] =
    PostgresFixture.make.map(fixture => Backend(fixture.stores, fixture.revoke))

  private def key(): String = UUID.randomUUID().toString

  private def soon = ZIO.sleep(zio.Duration.fromMillis(100))

  private def contract(name: String, backend: => ZIO[Scope, Throwable, Backend]) =
    suite(name)(
      test("a proof is spent once") {
        for {
          sharedStores <- backend.map(_.stores)
          jti           = key()
          first        <- sharedStores.jtis.markUsed(jti, 1.minute)
          second       <- sharedStores.jtis.markUsed(jti, 1.minute)
          other        <- sharedStores.jtis.markUsed(key(), 1.minute)
        } yield assertTrue(first, !second, other)
      },
      test("of 32 nodes spending one proof at once, exactly one wins") {
        for {
          sharedStores <- backend.map(_.stores)
          jti           = key()
          wins         <- ZIO.foreachPar(1 to 32)(_ => sharedStores.jtis.markUsed(jti, 1.minute))
        } yield assertTrue(wins.count(identity) == 1)
      },
      test("a revoked token is revoked until its expiry; others are not") {
        for {
          backend       <- backend
          (live, lapsed) = (key(), key())
          before        <- backend.stores.denylist.isRevoked(live)
          _             <- backend.revoke(live, 1.minute)
          _             <- backend.revoke(lapsed, 1.milli)
          _             <- soon
          revoked       <- backend.stores.denylist.isRevoked(live)
          expired       <- backend.stores.denylist.isRevoked(lapsed)
        } yield assertTrue(!before, revoked, !expired)
      },
      test("a nonce is good once; an unknown or expired one never") {
        for {
          sharedStores  <- backend.map(_.stores)
          dpopNonceStore = sharedStores.nonces(1.minute)
          nonce         <- dpopNonceStore.createNonce
          first         <- dpopNonceStore.consume(nonce.value)
          second        <- dpopNonceStore.consume(nonce.value)
          unknown       <- dpopNonceStore.consume(key())
          stale         <- sharedStores.nonces(1.milli).createNonce
          _             <- soon
          expired       <- dpopNonceStore.consume(stale.value)
        } yield assertTrue(first, !second, !unknown, !expired)
      },
      test("of 32 requests with one nonce at once, exactly one succeeds") {
        for {
          sharedStores  <- backend.map(_.stores)
          dpopNonceStore = sharedStores.nonces(1.minute)
          nonce         <- dpopNonceStore.createNonce
          wins          <- ZIO.foreachPar(1 to 32)(_ => dpopNonceStore.consume(nonce.value))
        } yield assertTrue(wins.count(identity) == 1)
      }
    )

  def spec =
    suite("SharedStores")(contract("Redis", redis), contract("Postgres", postgres)) @@
      TestAspect.withLiveClock

}
