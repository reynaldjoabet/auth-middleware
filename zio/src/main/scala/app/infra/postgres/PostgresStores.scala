package app.infra.postgres

import scala.concurrent.duration.*

import app.infra.SharedStores
import auth.{DatabaseSettings, DpopNonce, LogContext, PostgresStoreSettings, TokenDenylist}
import auth.dpop.{DpopJtiStore, DpopNonceStore}
import com.augustnagro.magnum.{sql, SqlLiteral}
import com.nimbusds.openid.connect.sdk.Nonce
import zio.{Duration as ZDuration, Schedule, Scope, Task, UIO, ZIO}

/**
  * The shared auth state in Postgres, through Magnum: the counterparts of the stores in
  * `app.infra.redis`, over the tables of the http4s service's migration
  * `V2__shared_auth_state.sql`, so both services can share one database.
  *
  * Each call is one statement about one key, so it is atomic without a transaction. The http4s
  * service answers many concurrent calls with one statement (its `Batcher`); this one doesn't, and
  * needs more connections for the same load.
  *
  * Expiry is part of every condition, so an expired row reads as absent even before the sweeper
  * deletes it. Times come from the database clock alone (`now()`), never mixed with a node's.
  *
  * Calls fail closed: a timeout or a database error is raised, and the caller answers `503`.
  */
object PostgresStores {

  /**
    * The tables are missing: the migrations have not been applied to this database.
    */
  final class SchemaMissing(tables: Seq[String])
      extends IllegalStateException(
        s"The database has no table ${tables.mkString(", ")}: apply the migrations in db/migration"
      )

  /**
    * The stores, with the sweeper of expired rows running until the scope closes. Checks that the
    * tables exist and never creates them: the deployment runs the migrations.
    */
  def scoped(
      databaseSettings: DatabaseSettings,
      postgresStoreSettings: PostgresStoreSettings
  ): ZIO[Scope, Throwable, SharedStores] =
    for {
      postgresPool <- PostgresPool.scoped(
                        databaseSettings,
                        "auth-stores",
                        postgresStoreSettings.sessions,
                        postgresStoreSettings.commandTimeout,
                        Map(
                          // off: a crash can lose the last few hundred ms of spent jtis and nonces.
                          "synchronous_commit" -> (if (postgresStoreSettings.synchronousCommit) "on"
                                                   else "off"),
                          // Compiling these short statements would cost more than running them.
                          "jit" -> "off"
                        )
                      )
      _ <- requireTables(postgresPool)
      // A connection and a deadline of its own: under load the requests keep
      // every connection of the other pool busy.
      sweepingPostgresPool <-
        PostgresPool.scoped(databaseSettings, "auth-sweeper", size = 1, SweepTimeout)
      _ <- sweep(sweepingPostgresPool, postgresStoreSettings.sweepBatch)
             .repeat(Schedule.spaced(ZDuration.fromScala(postgresStoreSettings.sweepInterval)))
             .forkScoped
    } yield stores(postgresPool)

  private enum ExpiringTable(val table: String, val key: String) {

    case RevokedTokens extends ExpiringTable("auth.revoked_tokens", "jti")
    case UsedJtis      extends ExpiringTable("auth.dpop_spent_jtis", "jti")
    case Nonces        extends ExpiringTable("auth.dpop_nonces", "nonce")

  }

  private def requireTables(postgresPool: PostgresPool): Task[Unit] =
    ZIO
      .filter(ExpiringTable.values.toList.map(_.table))(table =>
        postgresPool.run(
          sql"SELECT to_regclass($table) IS NULL".query[Boolean].run().contains(true)
        )
      )
      .flatMap(missing => ZIO.fail(new SchemaMissing(missing)).unless(missing.isEmpty).unit)

  // --- stores ---------------------------------------------------------------

  /**
    * @param retentionMargin
    *   added to every spent `jti`'s retention: the database's clock ends the row, this node's clock
    *   ends the proof
    */
  private[postgres] def stores(
      postgresPool: PostgresPool,
      retentionMargin: FiniteDuration = 30.seconds
  ): SharedStores =
    SharedStores(
      denylist(postgresPool),
      (key, retention) => markJtiUsed(postgresPool, key, retention + retentionMargin),
      lifetime => nonces(postgresPool, lifetime)
    )

  private def denylist(postgresPool: PostgresPool): TokenDenylist =
    tokenId =>
      postgresPool.run(
        sql"""SELECT true FROM auth.revoked_tokens
              WHERE jti = $tokenId AND expires_at > now()""".query[Boolean].run().nonEmpty
      )

  // One row comes back when this call spent the key, none when it was already
  // spent. An expired row is taken over rather than blocking the insert.
  private def markJtiUsed(
      postgresPool: PostgresPool,
      key: String,
      retention: FiniteDuration
  ): Task[Boolean] =
    postgresPool.run(
      sql"""INSERT INTO auth.dpop_spent_jtis (jti, expires_at)
            VALUES ($key, now() + ${retention.toMillis} * interval '1 millisecond')
            ON CONFLICT (jti) DO UPDATE SET expires_at = EXCLUDED.expires_at
              WHERE auth.dpop_spent_jtis.expires_at <= now()""".update.run() == 1
    )

  private def nonces(postgresPool: PostgresPool, lifetime: FiniteDuration): DpopNonceStore =
    new DpopNonceStore {

      // Nimbus's Nonce is 256 bits of SecureRandom, base64url.
      def createNonce: Task[DpopNonce] =
        ZIO.succeed(new Nonce().getValue).flatMap { value =>
          postgresPool
            .run(
              sql"""INSERT INTO auth.dpop_nonces (nonce, expires_at)
                    VALUES ($value, now() + ${lifetime.toMillis} * interval '1 millisecond')""".update
                .run()
            )
            .as(DpopNonce.assume(value))
        }

      def consume(presented: String): Task[Boolean] =
        postgresPool.run(
          sql"""DELETE FROM auth.dpop_nonces
                WHERE nonce = $presented AND expires_at > now()""".update.run() == 1
        )

    }

  // --- sweeper --------------------------------------------------------------

  /**
    * Deadline for one sweep statement, on the sweeper's own connection.
    */
  private val SweepTimeout: FiniteDuration = 10.seconds

  /**
    * Deletes every expired row, a batch at a time. A failure is logged and the next round tries
    * again: expired rows are already ignored by every read, so a missed sweep costs space only.
    */
  private[postgres] def sweep(postgresPool: PostgresPool, batch: Int): UIO[Unit] =
    ZIO.foreachDiscard(ExpiringTable.values)(expiringTable =>
      postgresPool
        .run(deleteBatch(expiringTable, batch))
        .repeatWhile(_ >= batch)
        .catchAllCause(cause =>
          ZIO.logWarningCause("Expired rows not deleted, trying again next round", cause) @@
            LogContext.details("table" -> expiringTable.table)
        )
    )

  // SKIP LOCKED: nodes sweeping at the same moment take different rows instead
  // of waiting for each other. In a CTE, so the plan picks the batch once: a
  // plan may run a subquery inside IN again and again, and each run would lock
  // and delete another batch.
  private def deleteBatch(expiringTable: ExpiringTable, batch: Int)(using
      com.augustnagro.magnum.DbCon
  ): Int = {
    val table = SqlLiteral(expiringTable.table)
    val key   = SqlLiteral(expiringTable.key)
    sql"""WITH expired AS MATERIALIZED (
            SELECT $key FROM $table WHERE expires_at <= now()
            LIMIT $batch FOR UPDATE SKIP LOCKED
          )
          DELETE FROM $table t USING expired e WHERE t.$key = e.$key""".update.run()
  }

}
