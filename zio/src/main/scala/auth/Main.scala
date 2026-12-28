package auth

import java.util.concurrent.atomic.AtomicReference

import app.http.{CommonHttpClient, ReadinessDrain}
import app.infra.kafka.KafkaInvalidations
import app.infra.SharedStores
import auth.accesstoken.{AccessTokenConfig, TokenVerification}
import auth.dpop.*
import auth.mtls.ClientCertificates
import auth.revocation.{IntrospectionExchange, IntrospectionResponseVerifier, TokenIntrospection}
import com.nimbusds.jose.jwk.source.JWKSource
import com.nimbusds.jose.proc.SecurityContext
import io.opentelemetry.api.OpenTelemetry as OpenTelemetryApi
import javax.crypto.SecretKey
import zio.*
import zio.http.*
import zio.telemetry.opentelemetry.metrics.Meter
import zio.telemetry.opentelemetry.tracing.Tracing
import zio.telemetry.opentelemetry.OpenTelemetry

/**
  * The ZIO/zio-http build of the service: same environment variables, same Redis keys, same shared
  * auth core as the http4s service's `app.MultiNodeMain`, for a like-for-like comparison of the two
  * runtimes. Configuration is this module's own `application.conf`, read with zio-config
  * ([[ServiceConfig]]); logging is scribe ([[Logging]]).
  *
  * `-Dauth.zio.avoidContextSwitching=true` runs handlers on Netty's event loop instead of shifting
  * them to the ZIO executor (zio-http's `avoidContextSwitching`).
  */
object Main extends ZIOAppDefault {

  // ZIO's own logs (including a boot failure) go to scribe from the start.
  override val bootstrap: ZLayer[ZIOAppArgs, Any, Any] = Logging.layer

  // Closing Redis, Postgres, Kafka and the rest, after the server has stopped.
  private val CleanupTime: Duration = 3.seconds

  // Until the settings are read there is nothing to drain.
  private val shutdownLimit = new AtomicReference[Duration](CleanupTime)

  /**
    * The limit on the whole shutdown, read when it starts. ZIO's default waits forever, so one step
    * that hangs would keep the process until the platform kills it.
    */
  override def gracefulShutdownTimeout: Duration = shutdownLimit.get

  def run: ZIO[Any, Throwable, Unit] =
    ZIO
      .serviceWithZIO[ServiceConfig] { serviceConfig =>
        ZIO.succeed {
          Logging.configure(serviceConfig.logLevel)
          shutdownLimit.set(
            Duration.fromScala(
              serviceConfig.http.drainDelay + serviceConfig.http.shutdownTimeout
            ) + CleanupTime
          )
        } *> ZIO.scoped(serve(serviceConfig))
      }
      .provide(ServiceConfig.layer)

  // The instruments' scope name. Without an exporter configured (`OTEL_*`), or
  // the JVM option that turns it on, OpenTelemetry records nothing.
  private val telemetryLayer =
    ZLayer.make[OpenTelemetryApi & Tracing & Meter](
      OpenTelemetry.global,
      OpenTelemetry.contextZIO,
      OpenTelemetry.tracing("auth"),
      OpenTelemetry.metrics("auth")
    )

  private def keySourceFor(
      tokens: AccessTokenConfig,
      telemetry: AuthTelemetry
  ): JWKSource[SecurityContext] =
    TokenVerification.keySource(
      tokens,
      Some(telemetry.instrumentJwksRetriever(TokenVerification.retrieverFor(tokens))),
      telemetry.jwksCacheListener,
      telemetry.jwksRetryListener,
      telemetry.jwksOutageListener
    )

  private def serve(serviceConfig: ServiceConfig): ZIO[Scope, Throwable, Unit] =
    for {
      otel      <- telemetryLayer.build
      tracing    = otel.get[Tracing]
      telemetry <- AuthTelemetry.make(tracing, otel.get[Meter], otel.get[OpenTelemetryApi])
      shed      <- otel
                .get[Meter]
                .counterLong(
                  "http.server.shed",
                  description = Some("Requests rejected 503 by load shedding")
                )
      sharedStores <- SharedStores.scoped(serviceConfig)
      feed         <- ZIO.when(serviceConfig.revocation.kafka.enabled)(
                KafkaInvalidations.scoped(serviceConfig.revocation.kafka)
              )
      tokens     = serviceConfig.auth.toAccessTokenConfig
      keySource <- ZIO.acquireRelease(ZIO.attempt(keySourceFor(tokens, telemetry))) {
                     case closeable: java.io.Closeable =>
                       ZIO.attemptBlocking(closeable.close()).orDie
                     case _ => ZIO.unit
                   }
      _ <- ZIO.attemptBlocking(TokenVerification.requireKeys(tokens, keySource))
      // The feed's answers come from memory: a cache would only delay revocations.
      tokenDenylist = feed.getOrElse {
                        // Beneath the cache, so the metrics count real lookups only.
                        val measuredTokenDenylist =
                          telemetry.instrumentDenylist(sharedStores.denylist)
                        if (tokens.revocationCacheTtl.length > 0)
                          TokenDenylist.cached(
                            measuredTokenDenylist,
                            tokens.revocationCacheTtl,
                            tokens.revocationCacheMaxEntries
                          )
                        else measuredTokenDenylist
                      }
      authEvents   = new AuthEvents(telemetry)
      dpop        <- dpopVerifier(serviceConfig, sharedStores, authEvents)
      certificates =
        serviceConfig.auth.mtlsForwardedCertHeader.map(
          ClientCertificates.fromForwardedHeader(serviceConfig.auth.mtlsTrustedProxies, _)
        )
      tokenIntrospection  <- makeTokenIntrospection(serviceConfig.auth, keySource)
      accessTokenValidator = new AccessTokenValidator(
                               tokens,
                               keySource,
                               tokenDenylist,
                               authEvents,
                               tokenIntrospection,
                               telemetry
                             )
      authentication = new AccessTokenAuth(
                         accessTokenValidator,
                         authEvents,
                         dpop = dpop,
                         certificates = certificates
                       )
      config =
        Server.Config.default
          .binding(serviceConfig.http.host, serviceConfig.http.port)
          .idleTimeout(Duration.fromScala(serviceConfig.http.idleTimeout))
          .gracefulShutdownTimeout(Duration.fromScala(serviceConfig.http.shutdownTimeout))
          .avoidContextSwitching(sys.props.get("auth.zio.avoidContextSwitching").contains("true"))
      _ <-
        ZIO.logInfo("ZIO server starting") @@
          LogContext.details("host" -> serviceConfig.http.host, "port" -> serviceConfig.http.port)
      _ <- ReadinessDrain
             .serve(Duration.fromScala(serviceConfig.http.drainDelay))(draining =>
               HttpApi.routes(
                 authentication,
                 serviceConfig.http,
                 isReady = feed.fold(ZIO.succeed(true))(_.isReady),
                 draining = draining,
                 tracing = Some(tracing),
                 shed = shed.inc()
               )
             )
             .provide(Server.live, ZLayer.succeed(config))
    } yield ()

  private def makeTokenIntrospection(
      auth: AuthSettings,
      keySource: JWKSource[SecurityContext]
  ): ZIO[Scope, Throwable, Option[TokenIntrospection]] =
    for {
      endpointAndClient <-
        ZIO.fromEither(auth.introspection.endpointAndClient(auth.issuer)).mapError(new Exception(_))
      tokenIntrospection <- ZIO.foreach(endpointAndClient) { (endpoint, introspectionClient) =>
                              val responseVerifier = Option.when(auth.introspection.jwtResponse)(
                                IntrospectionResponseVerifier(
                                  auth.issuer.value,
                                  Set(auth.audience),
                                  keySource
                                )
                              )
                              for {
                                url                <- ZIO.fromEither(URL.decode(endpoint))
                                httpClient         <- CommonHttpClient.verifyingClient.build.map(_.get)
                                tokenIntrospection <- TokenIntrospection.make(
                                                        CommonHttpClient(
                                                          httpClient,
                                                          Duration.fromScala(
                                                            auth.introspection.requestTimeout
                                                          ),
                                                          maxResponseBytes = 64 * 1024
                                                        ),
                                                        url,
                                                        new IntrospectionExchange(
                                                          introspectionClient,
                                                          responseVerifier
                                                        ),
                                                        auth.introspection.cacheTtl
                                                      )
                              } yield tokenIntrospection
                            }
    } yield tokenIntrospection

  // A proof used on one node must be refused on every other. Either the shared
  // store keeps the used proofs, or it keeps single-use nonces and a proof can't
  // be repeated without one.
  private def dpopVerifier(
      serviceConfig: ServiceConfig,
      sharedStores: SharedStores,
      authEvents: AuthEvents
  ): UIO[Option[DpopVerifier]] = {
    val dpopNonceSettings = serviceConfig.auth.dpop.nonce
    val sharedNonce       = dpopNonceSettings.enabled && dpopNonceSettings.mode == DpopNonceMode.Redis
    val dpopJtiStore      =
      if (sharedNonce) DpopJtiStore.inMemory
      else ZIO.succeed(sharedStores.jtis)
    val nonces =
      if (!dpopNonceSettings.enabled) ZIO.none
      else if (sharedNonce)
        ZIO.some(DpopNonceValidator.fromStore(sharedStores.nonces(dpopNonceSettings.lifetime)))
      else
        nonceKey(dpopNonceSettings).map(key =>
          Some(
            DpopNonceValidator.stateless(
              new StatelessNonces(
                key,
                dpopNonceSettings.previousKeys.map(_.secretKey),
                dpopNonceSettings.lifetime
              )
            )
          )
        )
    ZIO.when(serviceConfig.auth.dpop.enabled)(
      dpopJtiStore.zip(nonces).flatMap(DpopVerifier.make(DpopConfig(), _, _, authEvents))
    )
  }

  private def nonceKey(dpopNonceSettings: DpopNonceSettings): UIO[SecretKey] =
    dpopNonceSettings.key match {
      case Some(key) => ZIO.succeed(key.secretKey)
      case None      =>
        ZIO.logWarning(
          "No DPOP_NONCE_KEY: nonces are valid on this node only, and until it restarts"
        ) *> ZIO.succeed(StatelessNonces.randomKey())
    }

}
