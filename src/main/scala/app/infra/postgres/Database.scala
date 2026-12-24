package app.infra.postgres

import cats.effect.{Resource, Sync}
import cats.syntax.all.catsSyntaxApplicativeError
import cats.syntax.flatMap.*

import app.config.DbConfig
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
      cfg: DbConfig
  )(using F: Sync[F]): Resource[F, HikariDataSource] =
    Resource.fromAutoCloseable(
      F.blocking {
        val hc = new HikariConfig()
        hc.setPoolName("auth-pool")
        hc.setJdbcUrl(cfg.jdbcUrl)
        hc.setUsername(cfg.user)
        hc.setPassword(cfg.password.value)
        hc.setMaximumPoolSize(cfg.maxPoolSize)
        hc.setMinimumIdle(cfg.maxPoolSize)
        hc.setConnectionTimeout(cfg.connectTimeout.toMillis)
        hc.setMaxLifetime(cfg.maxLifetime.toMillis)
        hc.setLeakDetectionThreshold(cfg.leakDetectionThreshold.toMillis)
        hc.setKeepaliveTime(120_000L)
        // An ALTER TABLE that waits for a long query makes every later query on
        // that table wait behind it. Give up instead: a migration that can't get
        // its lock fails the boot, and the restart tries again.
        hc.setConnectionInitSql("SET lock_timeout = '5s'")
        new HikariDataSource(hc)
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
      ds: HikariDataSource,
      baselineOnMigrate: Boolean = false
  )(using F: Sync[F]): F[Unit] =
    F.blocking(flyway(ds, baselineOnMigrate).migrate())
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
  def verifyMigrated[F[_]](ds: HikariDataSource)(using F: Sync[F]): F[Unit] =
    F.blocking(flyway(ds, baselineOnMigrate = false).info().pending().toList).flatMap {
      case Nil     => F.unit
      case missing => F.raiseError(SchemaBehind(missing.map(_.getScript)))
    }

  private def flyway(ds: HikariDataSource, baselineOnMigrate: Boolean): Flyway =
    Flyway
      .configure(getClass.getClassLoader)
      .dataSource(ds)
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
  def ping[F[_]](ds: HikariDataSource)(using F: Sync[F]): F[Boolean] =
    F.blocking {
      val c = ds.getConnection
      try c.isValid(2)
      finally c.close()
    }.handleError(_ => false)

}
