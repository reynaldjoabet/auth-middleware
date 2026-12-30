package app.infra.postgres

import java.util.UUID

import scala.concurrent.duration.*
import scala.util.Using

import cats.effect.{IO, Resource}

import app.config.{DatabaseConfig, Secret}
import com.zaxxer.hikari.HikariDataSource
import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*
import munit.CatsEffectSuite

/**
  * The startup checks against a real database. Each test gets an empty database of its own, so the
  * user needs `CREATEDB`. Runs under the same conditions as [[PostgresStoresSpec]].
  */
class DatabaseSpec extends CatsEffectSuite {

  private def env(name: String, default: String): String =
    sys.env.get(s"TEST_POSTGRES_$name").filter(_.nonEmpty).getOrElse(default)

  private val port = sys.env.get("TEST_POSTGRES_PORT").flatMap(_.toIntOption)

  override def munitIgnore: Boolean = port.isEmpty

  private val config = DatabaseConfig(
    host = env("HOST", "127.0.0.1"),
    port = port.getOrElse(5432).refineUnsafe[Interval.Closed[1, 65535]],
    name = env("DB", "auth"),
    user = env("USER", "auth"),
    password = Secret(env("PASSWORD", "unused")),
    maxPoolSize = 2,
    connectTimeout = 5.seconds,
    maxLifetime = 30.minutes,
    leakDetectionThreshold = 10.seconds,
    migrateOnStart = false,
    baselineOnMigrate = false
  )

  private def execute(dataSource: HikariDataSource, statement: String): IO[Unit] =
    IO.blocking {
      Using.resource(dataSource.getConnection)(connection =>
        Using.resource(connection.createStatement())(_.execute(statement))
      )
    }.void

  private def queryString(dataSource: HikariDataSource, query: String): IO[String] =
    IO.blocking {
      Using.resource(dataSource.getConnection) { connection =>
        Using.resource(connection.createStatement().executeQuery(query)) { rows =>
          assert(rows.next(), query)
          rows.getString(1)
        }
      }
    }

  private val emptyDatabase: Resource[IO, HikariDataSource] =
    for {
      admin <- Database.pool[IO](config)
      name   = s"spec_${UUID.randomUUID().toString.replace("-", "")}"
      _     <- Resource.make(execute(admin, s"CREATE DATABASE $name"))(_ =>
             execute(admin, s"DROP DATABASE $name WITH (FORCE)")
           )
      dataSource <- Database.pool[IO](config.copy(name = name))
    } yield dataSource

  test("an unmigrated schema is refused, naming the missing migrations, and left untouched") {
    emptyDatabase.use { dataSource =>
      for {
        refused <- interceptIO[Database.SchemaBehind](Database.verifyMigrated[IO](dataSource))
        tables  <- queryString(
                    dataSource,
                    "SELECT count(*) FROM pg_tables WHERE schemaname IN ('auth', 'public')"
                  )
      } yield {
        assert(refused.getMessage.contains("V1__init.sql"), refused.getMessage)
        assertEquals(tables, "0")
      }
    }
  }

  test("a migrated schema passes; one missing its latest migration is refused") {
    emptyDatabase.use { dataSource =>
      Database.migrate[IO](dataSource) *> Database.verifyMigrated[IO](dataSource) *>
        execute(dataSource, "DELETE FROM public.flyway_schema_history WHERE version = '3'") *>
        interceptIO[Database.SchemaBehind](Database.verifyMigrated[IO](dataSource)).map { refused =>
          assert(refused.getMessage.contains("V3__"), refused.getMessage)
          assert(!refused.getMessage.contains("V2__"), refused.getMessage)
        }
    }
  }

  test("a schema newer than this build passes, so a rollback can start") {
    emptyDatabase.use { dataSource =>
      Database.migrate[IO](dataSource) *>
        execute(
          dataSource,
          """INSERT INTO public.flyway_schema_history
               (installed_rank, version, description, type, script, installed_by, execution_time, success)
             VALUES (999, '999', 'from the future', 'SQL', 'V999__from_the_future.sql', 'spec', 1, true)"""
        ) *> Database.verifyMigrated[IO](dataSource)
    }
  }

  test("a statement gives up waiting for a lock") {
    Database.pool[IO](config).use(queryString(_, "SHOW lock_timeout")).assertEquals("5s")
  }

}
