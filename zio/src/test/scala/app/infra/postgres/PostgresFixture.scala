package app.infra.postgres

import scala.concurrent.duration.{Duration, DurationInt, FiniteDuration}

import app.infra.{SharedStores, TestServers}
import com.augustnagro.magnum.sql
import zio.{Scope, Task, ZIO}

/**
  * The Postgres stores over a database of the test's own.
  *
  * @param unpadded
  *   without the retention margin, so expiry can be tested in milliseconds
  */
final class PostgresFixture(
    val pool: PostgresPool,
    val stores: SharedStores,
    val unpadded: SharedStores
) {

  def revoke(jti: String, ttl: FiniteDuration): Task[Unit] =
    pool
      .run(
        sql"""INSERT INTO auth.revoked_tokens (jti, expires_at)
              VALUES ($jti, now() + ${ttl.toMillis} * interval '1 millisecond')""".update.run()
      )
      .unit

  def usedJtiCount: Task[Int] =
    pool.run(sql"SELECT count(*)::int FROM auth.dpop_spent_jtis".query[Int].run().sum)

}

object PostgresFixture {

  def make: ZIO[Scope, Throwable, PostgresFixture] = withPool(size = 4, 5.seconds)

  def withPool(size: Int, timeout: FiniteDuration): ZIO[Scope, Throwable, PostgresFixture] =
    for {
      databaseSettings <- TestServers.database()
      postgresPool     <- PostgresPool.scoped(databaseSettings, "test", size, timeout)
    } yield new PostgresFixture(
      postgresPool,
      PostgresStores.stores(postgresPool),
      PostgresStores.stores(postgresPool, retentionMargin = Duration.Zero)
    )

}
