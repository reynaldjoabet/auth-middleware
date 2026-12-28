package app.infra.postgres

import cats.effect.{Resource, Sync}
import cats.syntax.all.catsSyntaxApplicativeError
import cats.syntax.flatMap.*

import app.config.DatabaseConfig
import com.zaxxer.hikari.{HikariConfig, HikariDataSource}
import org.flywaydb.core.Flyway
import org.slf4j.LoggerFactory

object Database {

  private val log = LoggerFactory.getLogger(getClass)

  /**
    * The schema is missing migrations this build needs.
    */
  final class SchemaBehind(missing: List[String])
      extends IllegalStateException(
        s"The database schema is missing migration(s) ${missing.mkString(", ")}; apply them, or set " +
          "app.db.migrate-on-start"
      )

  def pool[F[_]](
      databaseConfig: DatabaseConfig
  )(using F: Sync[F]): Resource[F, HikariDataSource] =
    Resource.fromAutoCloseable(
      F.blocking {
        val poolConfig = new HikariConfig()
        poolConfig.setPoolName("auth-pool")
        poolConfig.setJdbcUrl(databaseConfig.jdbcUrl)
        poolConfig.setUsername(databaseConfig.user)
        poolConfig.setPassword(databaseConfig.password.value)
        poolConfig.setMaximumPoolSize(databaseConfig.maxPoolSize)
        poolConfig.setMinimumIdle(databaseConfig.maxPoolSize)
        poolConfig.setConnectionTimeout(databaseConfig.connectTimeout.toMillis)
        poolConfig.setMaxLifetime(databaseConfig.maxLifetime.toMillis)
        poolConfig.setLeakDetectionThreshold(databaseConfig.leakDetectionThreshold.toMillis)
        poolConfig.setKeepaliveTime(120_000L)
        // An ALTER TABLE that waits for a long query makes every later query on
        // that table wait behind it. Give up instead: a migration that can't get
        // its lock fails the boot, and the restart tries again.
        poolConfig.setConnectionInitSql("SET lock_timeout = '5s'")
        new HikariDataSource(poolConfig)
      }
    )

  /**
    * Applies pending Flyway migrations from `classpath:db/migration`, using the app's own pool so
    * migration and runtime provably talk to the same database.
    *
    * Runs before the server binds, and a failure aborts the boot: a node whose schema is not at the
    * expected version must never start serving. Flyway takes a database-level lock for the
    * duration, so rolling out N replicas at once is safe — the first to acquire it migrates, the
    * rest wait and then find nothing pending.
    *
    * @param baselineOnMigrate
    *   one-shot adoption switch for a database that already carries the schema (someone applied the
    *   SQL by hand). It marks the current state as the baseline instead of failing on "relation
    *   already exists" — which also means it *skips* V1 rather than applying it, so leave it off in
    *   steady state or a genuinely empty database silently comes up empty.
    */
  def migrate[F[_]](
      dataSource: HikariDataSource,
      baselineOnMigrate: Boolean = false
  )(using F: Sync[F]): F[Unit] =
    F.blocking(flyway(dataSource, baselineOnMigrate).migrate())
      .flatMap(result =>
        F.delay(
          log.info(
            "Schema migration complete: {} migration(s) applied, schema version {}",
            result.migrationsExecuted,
            Option(result.targetSchemaVersion)
              .orElse(Option(result.initialSchemaVersion))
              .getOrElse("unknown")
          )
        )
      )

  /**
    * For deployments that migrate in a step of their own (`migrate-on-start = false`): fails with
    * [[SchemaBehind]] when a migration this build ships has not been applied. Changes nothing.
    *
    * A schema *newer* than this build passes. During a rollout the old version runs on the new
    * schema, and a rollback has to be able to start on it.
    */
  def verifyMigrated[F[_]](dataSource: HikariDataSource)(using F: Sync[F]): F[Unit] =
    F.blocking(flyway(dataSource, baselineOnMigrate = false).info().pending().toList).flatMap {
      case Nil     => F.unit
      case missing => F.raiseError(SchemaBehind(missing.map(_.getScript)))
    }

  private def flyway(dataSource: HikariDataSource, baselineOnMigrate: Boolean): Flyway =
    Flyway
      .configure(getClass.getClassLoader)
      .dataSource(dataSource)
      .locations("classpath:db/migration")
      // Pin where the history table lives. Left to the connection's
      // search_path ("$user", public), it moves: V1 creates schema `auth`,
      // so for a database user named `auth` (the default) the first boot
      // records history in `public` and every later boot looks in `auth`,
      // finds tables but no history, and refuses to start.
      .defaultSchema("public")
      // Checksum drift on an already-applied migration means the file was
      // edited after the fact; fail rather than run on an unknown schema.
      .validateOnMigrate(true)
      // `clean` drops every object in the schema. Nothing in this service
      // ever wants that, so make it structurally unavailable.
      .cleanDisabled(true)
      .baselineOnMigrate(baselineOnMigrate)
      // The pool is already up, so the database is reachable; a couple of
      // retries only cover a failover flapping at exactly the wrong moment.
      .connectRetries(3)
      .connectRetriesInterval(2)
      .load()

  /**
    * Readiness probe: borrow a connection and validate it, never throwing.
    */
  def ping[F[_]](dataSource: HikariDataSource)(using F: Sync[F]): F[Boolean] =
    F.blocking {
      val connection = dataSource.getConnection
      try connection.isValid(2)
      finally connection.close()
    }.handleError(_ => false)

}
