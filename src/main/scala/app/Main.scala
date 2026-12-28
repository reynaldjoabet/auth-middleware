package app

import scala.concurrent.duration.*

import cats.effect.{IO, IOApp, Resource}
import cats.effect.unsafe.IORuntimeConfig

import auth.{AuthEvents, AuthTelemetry}
import org.http4s.server.Server as Http4sServer
import org.slf4j.LoggerFactory
import org.typelevel.otel4s.oteljava.OtelJava
import org.typelevel.otel4s.trace.Tracer
import app.config.{AppConfig, AppConfigLoader}
import app.http.Server
import app.infra.{Invalidations, SharedStores}

object Main extends IOApp.Simple {

  private val log = LoggerFactory.getLogger(getClass)

  protected override def runtimeConfig: IORuntimeConfig =
    super.runtimeConfig.copy(cpuStarvationCheckInterval = 10.seconds)

  // The whole app as one Resource: revocation store (Redis or Postgres) → DB
  // pool → token validator → Ember, released in reverse on SIGTERM.
  private def app(appConfig: AppConfig): Resource[IO, Http4sServer] =
    for {
      sharedStores  <- SharedStores.resource(appConfig)
      invalidations <- Invalidations.resource(appConfig)
      tokenDenylist  = invalidations.fold(sharedStores.denylist)(identity)
      // GlobalOpenTelemetry, autoconfigured via the
      // -Dotel.java.global-autoconfigure.enabled=true javaOption; noop when no
      // exporter is configured, so local runs cost nothing.
      otel             <- Resource.eval(OtelJava.global[IO])
      meter            <- Resource.eval(otel.meterProvider.get("auth-middleware"))
      given Tracer[IO] <- Resource.eval(
                            otel.tracerProvider.get("auth-middleware")
                          )
      otelEvents <- Resource.eval(AuthEvents.otel[IO](meter))
      events      = AuthEvents.combine(AuthEvents.slf4j[IO](), otelEvents)
      // Counters say what was decided; this says what it cost and which
      // dependency spent it.
      telemetry <- AuthTelemetry.otel[IO](meter)
      shed      <- Resource.eval(
                meter
                  .counter[Long]("http.server.shed")
                  .withDescription("Requests rejected 503 by load shedding")
                  .create
              )
      // No jti/nonce override: single node uses the in-memory jti checker and
      // config-driven stateless nonces. The shared store backs only revocation.
      server <- Server.resource[IO](
                  Invalidations.withoutRevocationCache(appConfig),
                  tokenDenylist,
                  events,
                  telemetry,
                  onShed = Some(shed.inc()),
                  ready = invalidations.map(_.isReady)
                )
    } yield server

  val run: IO[Unit] =
    // Before anything can log: scribe is configured in code, not by a file on
    // the classpath, so an unconfigured logger would silently use defaults.
    IO(Logging.configure()) *> AppConfigLoader.load[IO].flatMap { appConfig =>
      // Secrets (db password, nonce keys, client secrets) are `Secret`s with a
      // redacted toString, so logging config values here cannot leak them.
      IO(
        log.info(
          "Configuration loaded: http={}, db={}",
          appConfig.http,
          appConfig.db.jdbcUrl
        )
      ) *>
        app(appConfig).use { server =>
          IO(log.info("Server listening on {}", server.address)) *> IO.never
        }
    }

}
