package app.infra

import java.util.UUID

import auth.{DatabaseName, DatabaseUser}
import auth.{DatabaseSettings, HostName, Port}
import org.flywaydb.core.Flyway
import org.testcontainers.containers.GenericContainer
import org.testcontainers.kafka.KafkaContainer
import org.testcontainers.postgresql.PostgreSQLContainer
import org.testcontainers.utility.DockerImageName
import sage.backend.SageClient
import sage.client.{AuthConfig, Endpoint, SageConfig, Topology}
import zio.{Config, Scope, Task, ZIO}

/**
  * Real servers in Docker, each started once per test JVM, by the first test that needs it. They
  * are removed when the JVM ends.
  */
object TestServers {

  // Docker opens the ports to the local network, so no password is guessable.
  private def password(): String = UUID.randomUUID().toString

  private def pinned(image: String, digest: String): DockerImageName =
    DockerImageName.parse(s"$image@sha256:$digest")

  // --- Postgres -------------------------------------------------------------

  private val Template = "auth_template"

  // Every test copies this database, so nothing may be connected to it.
  private lazy val postgres: PostgreSQLContainer = {
    val server = new PostgreSQLContainer(
      pinned(
        "postgres", // 19.0-alpine
        "6b82e2d3451fb17269ec8993e3aaad8e02f8d729c8c207a0a3cb83a3e938b6b8"
      ).asCompatibleSubstituteFor("postgres")
    )
    val _ = server.withPassword(password())
    // Every test opens connections of its own; nothing here must survive a crash.
    server.setCommand("postgres", "-c", "max_connections=300", "-c", "fsync=off")
    server.start()
    execute(server, s"CREATE DATABASE $Template")
    val _ = Flyway
      .configure()
      .dataSource(urlOf(server, Template), server.getUsername, server.getPassword)
      .locations("classpath:migration")
      .defaultSchema("public")
      .load()
      .migrate()
    execute(server, s"ALTER DATABASE $Template WITH ALLOW_CONNECTIONS false")
    server
  }

  private def urlOf(server: PostgreSQLContainer, database: String): String =
    s"jdbc:postgresql://${server.getHost}:${server.getMappedPort(5432)}/$database"

  private def execute(server: PostgreSQLContainer, statement: String): Unit = {
    val connection = java.sql.DriverManager.getConnection(
      urlOf(server, server.getDatabaseName),
      server.getUsername,
      server.getPassword
    )
    try {
      val _ = connection.createStatement().execute(statement)
    } finally connection.close()
  }

  /**
    * A database of the test's own: a copy with the migrations applied, or an empty one.
    */
  def database(migrated: Boolean = true): ZIO[Scope, Throwable, DatabaseSettings] = {
    val name = s"test_${UUID.randomUUID().toString.replace("-", "")}"
    val from = if (migrated) Template else "template1"
    ZIO
      .acquireRelease(
        ZIO.attemptBlocking(execute(postgres, s"CREATE DATABASE $name TEMPLATE $from"))
      )(_ => ZIO.attemptBlocking(execute(postgres, s"DROP DATABASE $name WITH (FORCE)")).orDie)
      .as(
        DatabaseSettings(
          HostName.assume(postgres.getHost),
          Port.assume(postgres.getMappedPort(5432).intValue),
          DatabaseName.assume(name),
          DatabaseUser.assume(postgres.getUsername),
          Some(Config.Secret(postgres.getPassword))
        )
      )
  }

  // --- Valkey ---------------------------------------------------------------

  private final class Valkey(val secret: String)
      extends GenericContainer[Valkey](
        pinned(
          "valkey/valkey", // 9-alpine
          "3ad5a213cb1bc2fd4a113c89b6248a88655a6bf1dda69519d04e03cd3e3d2742"
        )
      )

  private lazy val valkey: Valkey = {
    val server = new Valkey(password())
    server.addExposedPort(6379)
    server.setCommand("valkey-server", "--requirepass", server.secret)
    server.start()
    server
  }

  /**
    * A client of the one Valkey server; tests keep apart by using random keys.
    */
  def redis: ZIO[Scope, Throwable, SageClient] =
    ZIO
      .attemptBlocking(
        SageConfig(
          auth = Some(AuthConfig(password = valkey.secret, username = "default")),
          topology =
            Topology.Standalone(Endpoint(valkey.getHost, valkey.getMappedPort(6379).intValue))
        )
      )
      .flatMap(SageClient.scoped(_))

  // --- Kafka ----------------------------------------------------------------

  private lazy val kafka: KafkaContainer = {
    val server = new KafkaContainer(
      pinned(
        "apache/kafka", // 4.4.0
        "833b867a9585a141da455dc2b57431c65cbccb27f11c91f694444cca9f777e0f"
      )
    )
    server.start()
    server
  }

  def kafkaServers: Task[String] = ZIO.attemptBlocking(kafka.getBootstrapServers)

}
