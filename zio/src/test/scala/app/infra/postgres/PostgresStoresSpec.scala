package app.infra.postgres

import java.util.concurrent.{CountDownLatch, TimeoutException}

import scala.concurrent.duration.DurationInt

import app.infra.TestServers
import auth.{PostgresStoreSettings, StoreSessions, SweepBatch, TimeLimit}
import com.augustnagro.magnum.sql
import zio.{Schedule, ZIO}
import zio.test.*

/**
  * What is particular to the Postgres backend; `SharedStoresSpec` has what every backend must do.
  */
object PostgresStoresSpec extends ZIOSpecDefault {

  private val settings = PostgresStoreSettings(
    sessions = StoreSessions(2),
    commandTimeout = TimeLimit.assume(5.seconds),
    synchronousCommit = false,
    sweepInterval = TimeLimit.assume(100.millis),
    sweepBatch = SweepBatch(2)
  )

  private def soon = ZIO.sleep(zio.Duration.fromMillis(50))

  def spec = suite("PostgresStores")(
    test("an expired proof reads as unspent before any sweep, and can be spent again once") {
      for {
        jtis  <- PostgresFixture.make.map(_.unpadded.jtis)
        first <- jtis.markUsed("a", 1.milli)
        _     <- soon
        again <- jtis.markUsed("a", 1.minute)
        after <- jtis.markUsed("a", 1.minute)
      } yield assertTrue(first, again, !after)
    },
    test("the sweeper deletes every expired row, in batches, and no other") {
      for {
        fixture <- PostgresFixture.make
        _       <- ZIO.foreachDiscard(1 to 5)(tokenIndex =>
               fixture.unpadded.jtis.markUsed(s"old-$tokenIndex", 1.milli)
             )
        _      <- fixture.unpadded.jtis.markUsed("live", 1.minute)
        _      <- soon
        before <- fixture.usedJtiCount
        _      <- PostgresStores.sweep(fixture.pool, batch = 2)
        after  <- fixture.usedJtiCount
      } yield assertTrue(before == 6, after == 1)
    },
    test("the stores sweep by themselves while they are open") {
      for {
        databaseSettings <- TestServers.database()
        _                <- PostgresStores.scoped(databaseSettings, settings)
        postgresPool     <- PostgresPool.scoped(databaseSettings, "test", 1, 5.seconds)
        _                <- postgresPool.run(
               sql"""INSERT INTO auth.dpop_nonces (nonce, expires_at)
                     VALUES ('old', now() - interval '1 second')""".update.run()
             )
        left =
          postgresPool.run(sql"SELECT count(*)::int FROM auth.dpop_nonces".query[Int].run().sum)
        gone <- left
                  .repeat(
                    Schedule.recurUntil[Int](_ == 0) <* Schedule.spaced(zio.Duration.fromMillis(50))
                  )
                  .timeout(zio.Duration.fromSeconds(20))
      } yield assertTrue(gone.isDefined)
    },
    test("refuses to start on a database without the tables, and names them") {
      for {
        databaseSettings <- TestServers.database(migrated = false)
        failed           <- ZIO.scoped(PostgresStores.scoped(databaseSettings, settings)).flip
      } yield assertTrue(failed.getMessage.contains("auth.dpop_spent_jtis"))
    },
    test("with every connection busy, a call fails at its deadline instead of waiting") {
      for {
        fixture <- PostgresFixture.withPool(size = 1, 1.second)
        held     = new CountDownLatch(1)
        // Not a statement, so `statement_timeout` doesn't end it.
        _ <- fixture.pool
               .run {
                 held.countDown()
                 Thread.sleep(4000L)
               }
               .ignoreLogged
               .fork
        _     <- ZIO.attemptBlocking(held.await())
        timed <- fixture.stores.denylist.isRevoked("a").either.timed
      } yield assertTrue(
        timed._2.left.toOption.exists(_.isInstanceOf[TimeoutException]),
        timed._1.toMillis < 3000L
      )
    },
    test("Postgres ends a stalled statement, so its connection serves again") {
      for {
        fixture <- PostgresFixture.withPool(size = 1, 1.second)
        stalled <- fixture.pool.run(sql"SELECT 1 FROM pg_sleep(20)".query[Int].run()).either
        after   <- fixture.stores.denylist
                   .isRevoked("a")
                   .retry(Schedule.spaced(zio.Duration.fromMillis(100)) && Schedule.recurs(3))
                   .either
      } yield assertTrue(stalled.isLeft, after == Right(false))
    }
  ) @@ TestAspect.withLiveClock

}
