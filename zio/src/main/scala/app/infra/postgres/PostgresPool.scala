package app.infra.postgres

import java.util.concurrent.TimeoutException

import scala.concurrent.duration.FiniteDuration

import auth.DatabaseSettings
import com.augustnagro.magnum.{DbCon, SqlLogger}
import com.augustnagro.magnum.magzio.TransactorZIO
import com.zaxxer.hikari.{HikariConfig, HikariDataSource}
import zio.*

/**
  * A fixed number of connections for one kind of work, with a deadline on every call.
  *
  * A JDBC call blocks its thread and can't be interrupted, so a caller past the deadline stops
  * waiting while the statement goes on. It keeps its connection until Postgres ends it, which the
  * connection's `statement_timeout` (the same limit) sees to. Callers beyond the number of
  * connections wait for a permit as fibers, not on blocked threads.
  */
private[postgres] final class PostgresPool private (
    transactor: TransactorZIO,
    permits: Semaphore,
    timeout: FiniteDuration
) {

  /**
    * Runs `statements` on one connection, each committed on its own. Fails with a
    * `TimeoutException` past the deadline, the wait for a connection included.
    */
  def run[A](statements: DbCon ?=> A): Task[A] =
    permits
      .withPermit(transactor.connect(statements))
      .disconnect
      .timeoutFail(new TimeoutException(s"Postgres call exceeded $timeout"))(
        Duration.fromScala(timeout)
      )

}

private[postgres] object PostgresPool {

  /**
    * Opens the connections, so a database that can't be reached fails the boot rather than the
    * first requests.
    *
    * @param sessionSettings
    *   Postgres settings of every connection, besides `statement_timeout`
    */
  def scoped(
      databaseSettings: DatabaseSettings,
      name: String,
      size: Int,
      timeout: FiniteDuration,
      sessionSettings: Map[String, String] = Map.empty
  ): ZIO[Scope, Throwable, PostgresPool] =
    for {
      source <-
        ZIO.fromAutoCloseable(
          ZIO.attemptBlocking(open(databaseSettings, name, size, timeout, sessionSettings))
        )
      // NoOp: Magnum's own logger prints the values of a statement at TRACE.
      transactor <- (ZLayer.succeed[javax.sql.DataSource](source) >>>
                      TransactorZIO.layer(SqlLogger.NoOp)).build.map(_.get)
      permits <- Semaphore.make(size.toLong)
    } yield new PostgresPool(transactor, permits, timeout)

  private def open(
      databaseSettings: DatabaseSettings,
      name: String,
      size: Int,
      timeout: FiniteDuration,
      sessionSettings: Map[String, String]
  ): HikariDataSource = {
    val settings = sessionSettings + ("statement_timeout" -> timeout.toMillis.toString)
    val config   = new HikariConfig()
    config.setPoolName(name)
    config.setJdbcUrl(s"jdbc:postgresql://${databaseSettings.host}:${databaseSettings.port}/${databaseSettings.name}")
    config.setUsername(databaseSettings.user)
    // Required by ServiceConfig when this backend is chosen.
    databaseSettings.password.foreach(password => config.setPassword(password.stringValue))
    config.setMaximumPoolSize(size)
    config.setMinimumIdle(size)
    // How long the boot waits for the first connection. A request has its own,
    // shorter deadline.
    config.setConnectionTimeout(5000L)
    config.addDataSourceProperty("ApplicationName", "auth-middleware-zio")
    config.addDataSourceProperty(
      "options",
      settings.map((key, value) => s"-c $key=$value").mkString(" ")
    )
    new HikariDataSource(config)
  }

}
