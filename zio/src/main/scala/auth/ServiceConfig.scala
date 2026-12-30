package auth

import java.net.URI
import java.util.Base64

import scala.concurrent.duration.{Duration, FiniteDuration, NANOSECONDS}
import scala.util.Try

import auth.accesstoken.AccessTokenConfig
import auth.dpop.DpopKeys
import auth.mtls.TrustedProxies
import auth.revocation.{IntrospectionClient, PrivateKeyJwt}
import com.nimbusds.jose.jwk.JWK
import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*
import sage.client.{
  AuthConfig as SageAuth,
  Endpoint,
  SageConfig,
  TlsConfig,
  Topology,
  TrustSource,
  WatchdogConfig
}
import javax.crypto.SecretKey
import scribe.Level
import zio.{Config, ConfigProvider, IO, Layer, ZLayer}
import zio.config.derivation.kebabCase
import zio.config.magnolia.{deriveConfig, DeriveConfig}
import zio.config.typesafe.TypesafeConfigProvider
import ConfigInstances.given

/**
  * The ZIO service's configuration: the `app` tree of `application.conf` (environment overrides
  * included), read with zio-config. The keys are derived from the field names, in kebab case
  * (`maxInFlight` is `max-in-flight`), so renaming a field renames its key; `ServiceConfigSpec`
  * reads the real `application.conf` to catch that.
  *
  * The rules are in the field types. A value that breaks one fails the boot with its full key path
  * in the message.
  */
@kebabCase
final case class ServiceConfig(
    logLevel: Level = Level.Info,
    http: HttpSettings,
    auth: AuthSettings,
    store: StoreSettings,
    revocation: RevocationSettings,
    db: DatabaseSettings,
    redis: RedisSettings
)

object ServiceConfig {

  val config: Config[ServiceConfig] =
    deriveConfig[ServiceConfig].mapOrFail(validate).nested("app")

  private def validate(serviceConfig: ServiceConfig): Either[Config.Error, ServiceConfig] =
    Either.cond(
      serviceConfig.store.backend != StoreBackend.Postgres || serviceConfig.db.password.nonEmpty,
      serviceConfig,
      Config.Error.InvalidData(message = "db.password is required when store.backend is postgres")
    )

  /**
    * `application.conf` on the classpath, `${?ENV}` substitutions resolved. A required variable
    * that is not set (`${AUTH_ISSUER}`) is a [[zio.Config.Error]] like any other invalid value.
    */
  val load: IO[Config.Error, ServiceConfig] =
    TypesafeConfigProvider
      .fromResourcePathZIO()
      .mapError(configError => Config.Error.InvalidData(message = configError.getMessage))
      .flatMap(loadFrom)

  /**
    * [[load]], once, at startup.
    */
  val layer: Layer[Config.Error, ServiceConfig] = ZLayer(load)

  /**
    * For tests: the same descriptor over another source.
    */
  def loadFrom(provider: ConfigProvider): IO[Config.Error, ServiceConfig] = provider.load(config)

}

// --- value types -------------------------------------------------------------

type HostName = HostName.T
object HostName extends RefinedSubtype[String, NonBlank]

type Port = Port.T
object Port extends RefinedSubtype[Int, Interval.Closed[1, 65535]]

type Audience = Audience.T
object Audience extends RefinedSubtype[String, NonBlank]

type HeaderName = HeaderName.T
object HeaderName extends RefinedSubtype[String, Match["^[A-Za-z0-9-]+$"]]

// https only: tokens and this service's credentials are sent there.
type IntrospectionEndpoint = IntrospectionEndpoint.T
object IntrospectionEndpoint extends RefinedSubtype[String, HttpsUriNoFragment]

type IntrospectionClientId = IntrospectionClientId.T
object IntrospectionClientId extends RefinedSubtype[String, NonBlank]

type DatabaseName = DatabaseName.T
object DatabaseName extends RefinedSubtype[String, NonBlank]

type DatabaseUser = DatabaseUser.T
object DatabaseUser extends RefinedSubtype[String, NonBlank]

type StoreSessions = StoreSessions.T
object StoreSessions extends RefinedSubtype[Int, Positive]

type SweepBatch = SweepBatch.T
object SweepBatch extends RefinedSubtype[Int, Positive]

/**
  * `host:port`, comma separated.
  */
type KafkaServers = KafkaServers.T
object KafkaServers extends RefinedSubtype[String, NonBlank]

type KafkaTopic = KafkaTopic.T
object KafkaTopic extends RefinedSubtype[String, NonBlank]

type MaxInFlight = MaxInFlight.T
object MaxInFlight extends RefinedSubtype[Int, Positive]

/**
  * A cache's entry limit; `0` disables the cache.
  */
type CacheEntries = CacheEntries.T
object CacheEntries extends RefinedSubtype[Long, Positive0]

type RedisDatabase = RedisDatabase.T
object RedisDatabase extends RefinedSubtype[Int, Interval.Closed[0, 15]]

type RedisClientName = RedisClientName.T
object RedisClientName extends RefinedSubtype[String, NonBlank]

// Iron defines Positive0 for numbers only.
given Constraint[FiniteDuration, Positive0] {

  override inline def test(inline value: FiniteDuration): Boolean = value >= Duration.Zero
  override inline def message: String                             = "Should not be negative"

}

/**
  * A timeout or a time to live.
  */
type TimeLimit = TimeLimit.T
object TimeLimit extends RefinedSubtype[FiniteDuration, Positive0]

/**
  * How zio-config reads the types it has no instance for.
  */
private[auth] object ConfigInstances {

  private def invalid(message: String): Config.Error = Config.Error.InvalidData(message = message)

  /**
    * Any iron companion (`Port`, `Issuer`): reads the plain value, then checks the rule.
    */
  given refinedType: [T] => (mirror: RefinedType.Mirror[T], base: DeriveConfig[mirror.BaseType])
    => DeriveConfig[T] =
    base.mapOrFail(value => mirror.ops.either(value).left.map(invalid).map(_.asInstanceOf[T]))

  /**
    * An iron type without a companion, such as `NonEmptyList`.
    */
  given ironType: [A, C] => (base: DeriveConfig[A], rule: RuntimeConstraint[A, C])
    => DeriveConfig[A :| C] =
    base.mapOrFail(value => Either.cond(rule.test(value), value.assume[C], invalid(rule.message)))

  /**
    * A duration as HOCON writes it (`250 milliseconds`, `5 minutes`) or ISO-8601 (`PT5M`).
    */
  given finiteDuration: DeriveConfig[FiniteDuration] =
    DeriveConfig(Config.duration).mapAttempt(duration =>
      FiniteDuration(duration.toNanos, NANOSECONDS)
    )

  given trustedProxies: DeriveConfig[TrustedProxies] =
    DeriveConfig(Config.string).mapOrFail(raw => TrustedProxies.parse(raw).left.map(invalid))

  given level: DeriveConfig[Level] =
    DeriveConfig(Config.string).mapOrFail(raw =>
      Level.get(raw.trim).toRight(invalid(s"'$raw' is not a log level"))
    )

  // Present but blank is a deployment mistake (REDIS_PASSWORD=""), never "no password".
  given secret: DeriveConfig[Config.Secret] =
    DeriveConfig(Config.secret).mapOrFail(secret =>
      Either.cond(secret.stringValue.trim.nonEmpty, secret, invalid("must not be blank"))
    )

}

// --- settings ----------------------------------------------------------------

/**
  * zio-http server binding and back-pressure knobs.
  *
  * @param drainDelay
  *   on shutdown, how long the node keeps serving with `/ready` failing before it stops listening
  * @param shutdownTimeout
  *   after that, how long the requests in flight get to finish
  * @param maxInFlight
  *   requests handled concurrently before the excess is shed with `503`
  * @param requestTimeout
  *   upper bound on producing one response; past it the client gets `503`
  */
@kebabCase
final case class HttpSettings(
    host: HostName,
    port: Port,
    idleTimeout: TimeLimit,
    drainDelay: TimeLimit,
    shutdownTimeout: TimeLimit,
    maxInFlight: MaxInFlight,
    requestTimeout: TimeLimit
)

/**
  * The access-token rules; see [[auth.accesstoken.AccessTokenConfig]] for each field's meaning.
  * Issuer and JWKS URI have the types of the shared core.
  */
@kebabCase
final case class AuthSettings(
    issuer: Issuer,
    audience: Audience,
    jwksUri: JwksUri,
    cache: CacheSettings,
    dpop: DpopSettings,
    mtlsForwardedCertHeader: Option[HeaderName],
    mtlsTrustedProxies: TrustedProxies,
    introspection: IntrospectionSettings
) {

  def toAccessTokenConfig: AccessTokenConfig =
    AccessTokenConfig(
      issuer.value,
      audience,
      URI.create(jwksUri.value),
      verifiedTokenCacheMaxEntries = cache.verifiedTokens,
      verifiedTokenCacheMaxTtl = cache.verifiedTokenTtl,
      revocationCacheTtl = cache.revocationTtl
    )

}

object AuthSettings {

  given DeriveConfig[AuthSettings] = DeriveConfig.derived[AuthSettings].mapOrFail(validate)

  // Trusting the header from every peer would let anyone who reaches the service
  // directly present the certificate of a stolen token.
  private def requireTrustedProxies(authSettings: AuthSettings): Either[String, Unit] =
    Either.cond(
      authSettings.mtlsForwardedCertHeader.isEmpty || authSettings.mtlsTrustedProxies.nonEmpty,
      (),
      "mtls-forwarded-cert-header is set but mtls-trusted-proxies is empty: " +
        "name the proxies that set the header"
    )

  private def validate(authSettings: AuthSettings): Either[Config.Error, AuthSettings] =
    (for {
      _ <- requireTrustedProxies(authSettings)
      _ <- authSettings.introspection
             .endpointAndClient(authSettings.issuer)
             .left
             .map(missing => s"introspection.$missing is required when introspection is enabled")
    } yield authSettings).left.map(message => Config.Error.InvalidData(message = message))

}

/**
  * DPoP sender-constrained tokens (RFC 9449).
  */
@kebabCase
final case class DpopSettings(enabled: Boolean, nonce: DpopNonceSettings)

/**
  * Nonces this service requires in every proof.
  *
  * @param key
  *   the AES key for stateless nonces, the same on every node; without it, each start makes its own
  * @param previousKeys
  *   retired keys, accepted until the nonces made with them have expired
  */
@kebabCase
final case class DpopNonceSettings(
    enabled: Boolean,
    mode: DpopNonceMode,
    key: Option[NonceKey],
    previousKeys: List[NonceKey],
    lifetime: TimeLimit
)

/**
  * How a replayed proof is caught on another node.
  *
  *   - `Stateless`: nonces are encrypted timestamps, and the shared store keeps the used proofs
  *   - `Redis`: the shared store keeps the nonces, each good for one request; the used proofs stay
  *     on the node. The name is the http4s service's: it means the shared store.
  */
enum DpopNonceMode derives CanEqual {
  case Stateless, Redis
}

object DpopNonceMode {

  // By hand: the file writes the names in lower case.
  given DeriveConfig[DpopNonceMode] =
    DeriveConfig(Config.string).mapOrFail(raw =>
      DpopNonceMode.values
        .find(_.toString.equalsIgnoreCase(raw))
        .toRight(Config.Error.InvalidData(message = s"'$raw' is not stateless or redis"))
    )

}

/**
  * An AES key, base64 in the settings. A class of its own rather than an iron type because it must
  * not print its value.
  */
final class NonceKey private (val secretKey: SecretKey) {
  override def toString: String = "NonceKey(<redacted>)"
}

object NonceKey {

  // The message never repeats the value.
  given (secret: DeriveConfig[Config.Secret]) => DeriveConfig[NonceKey] =
    secret.mapOrFail(value =>
      Try(DpopKeys.nonceKeyFromBytes(Base64.getDecoder.decode(value.stringValue))).toEither
        .map(new NonceKey(_))
        .left
        .map(_ =>
          Config.Error.InvalidData(message = "must be 16, 24 or 32 bytes of AES key in base64")
        )
    )

}

/**
  * Asking the authorization server whether a token is still active (RFC 7662). With `enabled`, the
  * endpoint, the client id and the credential `clientAuth` names are required.
  *
  * @param jwtResponse
  *   ask for a signed answer (RFC 9701) and trust no other
  * @param cacheTtl
  *   how long an answer is reused, which is how late a revocation can take effect; `0` reuses none
  * @param requestTimeout
  *   bound on one call; past it the request fails closed with `503`
  */
@kebabCase
final case class IntrospectionSettings(
    enabled: Boolean,
    endpoint: Option[IntrospectionEndpoint],
    clientId: Option[IntrospectionClientId],
    clientAuth: IntrospectionClientAuth,
    clientSecret: Option[Config.Secret],
    privateKey: Option[SigningKey],
    jwtResponse: Boolean,
    cacheTtl: TimeLimit,
    requestTimeout: TimeLimit
) {

  /**
    * Where to ask and as whom, when enabled. `Left` names the setting that is missing.
    *
    * @param issuer
    *   the authorization server's issuer identifier, the only audience of a client assertion
    */
  def endpointAndClient(
      issuer: Issuer
  ): Either[String, Option[(IntrospectionEndpoint, IntrospectionClient)]] =
    if (!enabled) Right(None)
    else
      for {
        url                 <- endpoint.toRight("endpoint")
        id                  <- clientId.toRight("client-id")
        introspectionClient <- clientAuth match {
                                 case IntrospectionClientAuth.ClientSecretBasic =>
                                   clientSecret
                                     .toRight("client-secret")
                                     .map(secret =>
                                       IntrospectionClient.Secret(id, secret.stringValue)
                                     )
                                 case IntrospectionClientAuth.PrivateKeyJwt =>
                                   privateKey
                                     .toRight("private-key")
                                     .map(key =>
                                       IntrospectionClient
                                         .SignedAssertion(id, PrivateKeyJwt(key.jwk, issuer.value))
                                     )
                               }
      } yield Some((url, introspectionClient))

}

enum IntrospectionClientAuth derives CanEqual {
  case ClientSecretBasic, PrivateKeyJwt
}

object IntrospectionClientAuth {

  // By hand: the file writes the names in kebab case.
  given DeriveConfig[IntrospectionClientAuth] =
    DeriveConfig(Config.string).mapOrFail {
      case "client-secret-basic" => Right(ClientSecretBasic)
      case "private-key-jwt"     => Right(PrivateKeyJwt)
      case other                 =>
        Left(
          Config.Error.InvalidData(message =
            s"'$other' is not client-secret-basic or private-key-jwt"
          )
        )
    }

}

/**
  * This service's private key, a JWK in the settings. A class of its own rather than an iron type
  * because it must not print its value.
  */
final class SigningKey private (val jwk: JWK) {
  override def toString: String = "SigningKey(<redacted>)"
}

object SigningKey {

  // `PrivateKeyJwt` refuses a public or symmetric key. The message never
  // repeats the value.
  given (secret: DeriveConfig[Config.Secret]) => DeriveConfig[SigningKey] =
    secret.mapOrFail(value =>
      Try {
        val jwk = JWK.parse(value.stringValue)
        PrivateKeyJwt(jwk, "https://checked.example").formFields("checked"): Unit
        new SigningKey(jwk)
      }.toEither.left.map(_ =>
        Config.Error.InvalidData(message = "must be a private RSA, EC or Ed25519 key as a JWK")
      )
    )

}

/**
  * Hot-path caches, per node.
  *
  * @param verifiedTokens
  *   verified tokens remembered (`0` disables)
  * @param verifiedTokenTtl
  *   cap on reusing one verification
  * @param revocationTtl
  *   how long a denylist answer is reused — the worst-case revocation delay it adds (`0` disables)
  */
@kebabCase
final case class CacheSettings(
    verifiedTokens: CacheEntries,
    verifiedTokenTtl: TimeLimit,
    revocationTtl: TimeLimit
)

/**
  * Where the auth state that nodes share is kept: `Redis` ([[RedisSettings]]) or `Postgres`
  * ([[DatabaseSettings]]).
  */
enum StoreBackend derives CanEqual {
  case Redis, Postgres
}

object StoreBackend {

  // By hand: the file writes the names in lower case.
  given DeriveConfig[StoreBackend] =
    DeriveConfig(Config.string).mapOrFail(raw =>
      StoreBackend.values
        .find(_.toString.equalsIgnoreCase(raw))
        .toRight(Config.Error.InvalidData(message = s"'$raw' is not redis or postgres"))
    )

}

@kebabCase
final case class StoreSettings(backend: StoreBackend, postgres: PostgresStoreSettings)

/**
  * @param sessions
  *   connections, each running one statement at a time
  * @param commandTimeout
  *   bound on one store call, the wait for a connection included; past it the request fails closed
  *   with `503`. Also the connections' `statement_timeout`.
  * @param synchronousCommit
  *   `false`: a write is acknowledged before it reaches disk
  * @param sweepInterval
  *   how often expired rows are deleted, `sweepBatch` at a time
  */
@kebabCase
final case class PostgresStoreSettings(
    sessions: StoreSessions,
    commandTimeout: TimeLimit,
    synchronousCommit: Boolean,
    sweepInterval: TimeLimit,
    sweepBatch: SweepBatch
)

/**
  * The database of the Postgres stores.
  *
  * @param password
  *   required when `store.backend` is `postgres`
  */
@kebabCase
final case class DatabaseSettings(
    host: HostName,
    port: Port,
    name: DatabaseName,
    user: DatabaseUser,
    password: Option[Config.Secret]
)

@kebabCase
final case class RevocationSettings(kafka: KafkaInvalidationSettings)

/**
  * Token invalidations published by the token service on a Kafka topic, applied by every node to a
  * local copy (`app.infra.kafka.KafkaInvalidations`). With `enabled`, revocation checks read that
  * copy instead of the shared store, and `auth.cache.revocation-ttl` is ignored.
  *
  * @param maxTokenLifetime
  *   the longest access-token lifetime the token service issues; how far back a node replays the
  *   topic on start. The topic's retention must be at least this long.
  * @param maxStaleness
  *   how long the copy may go without being confirmed current before checks fail closed with `503`
  * @param freshnessCheckInterval
  *   how often the node compares what it has applied with the topic's end offsets
  * @param retryBackoff
  *   wait before connecting again after the consumer fails
  * @param properties
  *   passed to the Kafka client as they are; secrets, so they never show in a logged config
  */
@kebabCase
final case class KafkaInvalidationSettings(
    enabled: Boolean,
    bootstrapServers: KafkaServers,
    topic: KafkaTopic,
    maxTokenLifetime: TimeLimit,
    maxStaleness: TimeLimit,
    freshnessCheckInterval: TimeLimit,
    retryBackoff: TimeLimit,
    properties: Map[String, Config.Secret]
) {

  def servers: List[String] = bootstrapServers.split(',').toList.map(_.trim).filter(_.nonEmpty)

}

object KafkaInvalidationSettings {

  given DeriveConfig[KafkaInvalidationSettings] =
    DeriveConfig
      .derived[KafkaInvalidationSettings]
      .mapOrFail(kafkaInvalidationSettings =>
        Either.cond(
          kafkaInvalidationSettings.freshnessCheckInterval < kafkaInvalidationSettings.maxStaleness,
          kafkaInvalidationSettings,
          Config.Error.InvalidData(message =
            "freshness-check-interval must be shorter than max-staleness, " +
              "or a healthy feed would read as stale between checks"
          )
        )
      )

}

/**
  * Standalone (one server) or cluster (seed list, topology discovered).
  */
enum RedisMode derives CanEqual {
  case Standalone, Cluster
}

object RedisMode {

  // By hand: the file writes the names in lower case.
  given DeriveConfig[RedisMode] =
    DeriveConfig(Config.string).mapOrFail(raw =>
      RedisMode.values
        .find(_.toString.equalsIgnoreCase(raw))
        .toRight(Config.Error.InvalidData(message = s"'$raw' is not standalone or cluster"))
    )

}

@kebabCase
final case class RedisNode(host: HostName, port: Port)

/**
  * The Redis or Valkey server of the shared auth state. `password` is optional so local/dev can
  * connect unauthenticated; TLS and auth are the expected production posture. It is a
  * `zio.Config.Secret`, so it never shows in a logged config.
  *
  * @param username
  *   passed to Redis as it is, so a plain `String`
  * @param commandTimeout
  *   upper bound on one command; past it the request fails closed with `503`
  */
@kebabCase
final case class RedisSettings(
    mode: RedisMode,
    nodes: NonEmptyList[RedisNode],
    username: String,
    password: Option[Config.Secret],
    database: RedisDatabase,
    tls: Boolean,
    clientName: RedisClientName,
    connectTimeout: TimeLimit,
    pingInterval: TimeLimit,
    pingTimeout: TimeLimit,
    commandTimeout: TimeLimit
) {

  /**
    * This module's Redis client configuration. The cats-effect and ZIO Sage clients each ship their
    * own `SageConfig`, so each service maps its own settings.
    */
  def toSageConfig: SageConfig = {
    val seeds    = nodes.map(node => Endpoint(node.host, node.port)).toVector
    val topology = mode match {
      // `nodes` is never empty, and standalone has exactly one: see RedisSettings.validate.
      case RedisMode.Standalone => Topology.Standalone(seeds.head)
      case RedisMode.Cluster    => Topology.Cluster(seeds)
    }
    SageConfig(
      connectTimeout = connectTimeout,
      watchdog = WatchdogConfig(pingInterval = pingInterval, pingTimeout = pingTimeout),
      auth = password.map(pw => SageAuth(password = pw.stringValue, username = username)),
      tls = Option.when(tls)(TlsConfig(TrustSource.System)),
      topology = topology,
      database = database,
      clientName = Some(clientName)
    )
  }

}

object RedisSettings {

  given DeriveConfig[RedisSettings] = DeriveConfig.derived[RedisSettings].mapOrFail(validate)

  // Rules about more than one field, checked at load so a misconfiguration fails
  // the boot with a clear message instead of an opaque connection error later.
  private def validate(redisSettings: RedisSettings): Either[Config.Error, RedisSettings] =
    redisSettings.mode match {
      case RedisMode.Standalone if redisSettings.nodes.sizeIs != 1 =>
        Left(
          Config.Error.InvalidData(message = "standalone mode expects exactly one node in nodes")
        )
      case RedisMode.Cluster if redisSettings.database != 0 =>
        Left(Config.Error.InvalidData(message = "cluster mode only supports database 0"))
      case _ => Right(redisSettings)
    }

}
