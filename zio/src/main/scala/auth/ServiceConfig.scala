package auth

import java.net.URI

import scala.concurrent.duration.{Duration, FiniteDuration, NANOSECONDS}

import auth.accesstoken.AccessTokenConfig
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
    redis: RedisSettings
)

object ServiceConfig {

  val descriptor: Config[ServiceConfig] = deriveConfig[ServiceConfig].nested("app")

  /**
    * `application.conf` on the classpath, `${?ENV}` substitutions resolved. A required variable
    * that is not set (`${AUTH_ISSUER}`) is a [[zio.Config.Error]] like any other invalid value.
    */
  val load: IO[Config.Error, ServiceConfig] =
    TypesafeConfigProvider
      .fromResourcePathZIO()
      .mapError(e => Config.Error.InvalidData(message = e.getMessage))
      .flatMap(from)

  /**
    * [[load]], once, at startup.
    */
  val layer: Layer[Config.Error, ServiceConfig] = ZLayer(load)

  /**
    * For tests: the same descriptor over another source.
    */
  def from(provider: ConfigProvider): IO[Config.Error, ServiceConfig] = provider.load(descriptor)

}

// --- value types -------------------------------------------------------------

type HostName = HostName.T
object HostName extends RefinedSubtype[String, NonBlank]

type Port = Port.T
object Port extends RefinedSubtype[Int, Interval.Closed[1, 65535]]

type Audience = Audience.T
object Audience extends RefinedSubtype[String, NonBlank]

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
    DeriveConfig(Config.duration).mapAttempt(d => FiniteDuration(d.toNanos, NANOSECONDS))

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
    cache: CacheSettings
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
  * The Redis revocation store. `password` is optional so local/dev can connect unauthenticated; TLS
  * and auth are the expected production posture. It is a `zio.Config.Secret`, so it never shows in
  * a logged config.
  *
  * @param username
  *   passed to Redis as it is, so a plain `String`
  * @param commandTimeout
  *   upper bound on one denylist lookup; past it the request fails closed with `503`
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
  private def validate(settings: RedisSettings): Either[Config.Error, RedisSettings] =
    settings.mode match {
      case RedisMode.Standalone if settings.nodes.sizeIs != 1 =>
        Left(
          Config.Error.InvalidData(message = "standalone mode expects exactly one node in nodes")
        )
      case RedisMode.Cluster if settings.database != 0 =>
        Left(Config.Error.InvalidData(message = "cluster mode only supports database 0"))
      case _ => Right(settings)
    }

}
