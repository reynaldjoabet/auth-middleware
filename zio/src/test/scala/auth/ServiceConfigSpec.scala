package auth

import java.util.Base64

import com.nimbusds.jose.jwk.gen.ECKeyGenerator
import com.nimbusds.jose.jwk.Curve
import com.typesafe.config.ConfigFactory
import zio.{Config, IO}
import zio.config.typesafe.TypesafeConfigProvider
import zio.test.*

object ServiceConfigSpec extends ZIOSpecDefault {

  /**
    * The `application.conf` the service ships, with `settings` (HOCON) in place of the environment.
    */
  def shipped(settings: String = ""): IO[Config.Error, ServiceConfig] =
    ServiceConfig.loadFrom(
      TypesafeConfigProvider.fromTypesafeConfig(
        ConfigFactory
          .parseString(settings)
          .withFallback(ConfigFactory.parseString("""
            AUTH_ISSUER = "https://issuer.example", AUTH_AUDIENCE = "api"
            AUTH_JWKS_URI = "https://issuer.example/jwks"
          """))
          .withFallback(ConfigFactory.parseResources("application.conf"))
          .resolve()
      )
    )

  private val introspecting =
    """AUTH_INTROSPECTION_ENABLED = true
      |AUTH_INTROSPECTION_ENDPOINT = "https://issuer.example/introspect"
      |AUTH_INTROSPECTION_CLIENT_ID = rs""".stripMargin

  private def refused(name: String, settings: String, path: String) =
    test(s"refuses $name, naming the key") {
      shipped(settings).flip.map(error => assertTrue(error.toString.contains(path)))
    }

  def spec = suite("ServiceConfig")(
    test("reads every value of the shipped application.conf") {
      shipped().map { serviceConfig =>
        assertTrue(
          serviceConfig.logLevel.name == "INFO",
          serviceConfig.http.host == "0.0.0.0",
          serviceConfig.http.port == 8080,
          serviceConfig.http.idleTimeout.toSeconds == 60L,
          serviceConfig.http.drainDelay.toSeconds == 5L,
          serviceConfig.http.shutdownTimeout.toSeconds == 20L,
          serviceConfig.http.maxInFlight == 1024,
          serviceConfig.http.requestTimeout.toSeconds == 10L,
          serviceConfig.auth.issuer.value == "https://issuer.example",
          serviceConfig.auth.audience == "api",
          serviceConfig.auth.jwksUri.value == "https://issuer.example/jwks",
          serviceConfig.auth.cache.verifiedTokens == 100000L,
          serviceConfig.auth.cache.verifiedTokenTtl.toMinutes == 5L,
          serviceConfig.auth.toAccessTokenConfig.revocationCacheTtl.toMillis == 1000L,
          serviceConfig.redis.mode == RedisMode.Standalone,
          serviceConfig.redis.nodes.map(node => s"${node.host}:${node.port}") == List(
            "localhost:6379"
          ),
          serviceConfig.redis.username == "default",
          serviceConfig.redis.password.isEmpty,
          serviceConfig.redis.database == 0,
          !serviceConfig.redis.tls,
          serviceConfig.redis.clientName == "auth-middleware-zio",
          serviceConfig.redis.connectTimeout.toSeconds == 10L,
          serviceConfig.redis.pingInterval.toSeconds == 60L,
          serviceConfig.redis.pingTimeout.toSeconds == 30L,
          serviceConfig.redis.commandTimeout.toMillis == 250L
        )
      }
    },
    // Optional or with a default: a wrong key name would go unnoticed above.
    test("reads the optional log level and password, and never prints the password") {
      shipped("LOG_LEVEL = debug, REDIS_PASSWORD = hunter2").map { serviceConfig =>
        assertTrue(
          serviceConfig.logLevel.name == "DEBUG",
          serviceConfig.redis.password.map(_.stringValue).contains("hunter2"),
          !serviceConfig.toString.contains("hunter2")
        )
      }
    },
    test("reads the drain delay, which may be zero") {
      shipped("HTTP_DRAIN_DELAY = 0s").map(config =>
        assertTrue(config.http.drainDelay.toMillis == 0L)
      )
    },
    test("reads a cluster") {
      shipped(
        """REDIS_MODE = Cluster
          |app.redis.nodes = [ { host = a, port = 1 }, { host = b, port = 2 } ]""".stripMargin
      ).map(config =>
        assertTrue(config.redis.mode == RedisMode.Cluster, config.redis.nodes.size == 2)
      )
    },
    test("reads the stores, the database and the invalidation feed") {
      shipped(
        """STORE_BACKEND = postgres, STORE_PG_SESSIONS = 4, DB_PASSWORD = hunter2, DB_HOST = db
          |REVOCATION_KAFKA_ENABLED = true, KAFKA_BOOTSTRAP_SERVERS = "a:1, b:2"
          |app.revocation.kafka.properties { "security.protocol" = SASL_SSL }""".stripMargin
      ).map { serviceConfig =>
        val (postgresStoreSettings, kafka) =
          (serviceConfig.store.postgres, serviceConfig.revocation.kafka)
        assertTrue(
          serviceConfig.store.backend == StoreBackend.Postgres,
          postgresStoreSettings.sessions == 4,
          postgresStoreSettings.commandTimeout.toMillis == 250L,
          !postgresStoreSettings.synchronousCommit,
          postgresStoreSettings.sweepInterval.toSeconds == 30L,
          postgresStoreSettings.sweepBatch == 1000,
          serviceConfig.db.host == "db",
          serviceConfig.db.port == 5432,
          serviceConfig.db.name == "auth",
          serviceConfig.db.user == "auth",
          kafka.enabled,
          kafka.servers == List("a:1", "b:2"),
          kafka.topic == "auth.token-invalidations",
          kafka.maxTokenLifetime.toMinutes == 60L,
          kafka.maxStaleness.toSeconds == 30L,
          kafka.freshnessCheckInterval.toSeconds == 1L,
          kafka.retryBackoff.toSeconds == 2L,
          kafka.properties.view.mapValues(_.stringValue).toMap ==
            Map("security.protocol" -> "SASL_SSL"),
          !serviceConfig.toString.contains("hunter2")
        )
      }
    },
    test("without the variables: Redis, and no feed") {
      shipped().map(serviceConfig =>
        assertTrue(
          serviceConfig.store.backend == StoreBackend.Redis,
          !serviceConfig.revocation.kafka.enabled,
          serviceConfig.revocation.kafka.properties.isEmpty
        )
      )
    },
    refused("Postgres without a password", "STORE_BACKEND = postgres", "db.password"),
    refused("an unknown backend", "STORE_BACKEND = mysql", "backend"),
    refused(
      "a freshness check as rare as the staleness limit",
      "app.revocation.kafka.freshness-check-interval = 30 seconds",
      "freshness-check-interval"
    ),
    refused("an http issuer", "AUTH_ISSUER = \"http://issuer.example\"", "issuer"),
    refused("a blank audience", "AUTH_AUDIENCE = \" \"", "audience"),
    refused("a JWKS URI with a fragment", "AUTH_JWKS_URI = \"https://a.example/#k\"", "jwks-uri"),
    refused("a blank password", "REDIS_PASSWORD = \"  \"", "password"),
    refused("a port out of range", "HTTP_PORT = 65536", "port"),
    refused("no requests in flight", "HTTP_MAX_IN_FLIGHT = 0", "max-in-flight"),
    refused("an unknown log level", "LOG_LEVEL = loud", "log-level"),
    refused("a negative time limit", "AUTH_REVOCATION_CACHE_TTL = \"-PT1S\"", "revocation-ttl"),
    refused("an unknown Redis mode", "REDIS_MODE = sentinel", "mode"),
    refused("a missing key", "app.redis.client-name = null", "client-name"),
    test("reads the nonce keys and the trusted proxies, and never prints a key") {
      val key = Base64.getEncoder.encodeToString(Array.fill[Byte](32)(7))
      shipped(
        s"""DPOP_NONCE_KEY = "$key"
           |DPOP_NONCE_MODE = redis
           |app.auth.dpop.nonce.previous-keys = [ "$key" ]
           |AUTH_MTLS_FORWARDED_CERT_HEADER = X-Forwarded-Client-Cert
           |AUTH_MTLS_TRUSTED_PROXIES = "10.0.0.0/8, fd00::/8"""".stripMargin
      ).map { serviceConfig =>
        val dpopNonceSettings = serviceConfig.auth.dpop.nonce
        assertTrue(
          dpopNonceSettings.mode == DpopNonceMode.Redis,
          dpopNonceSettings.key.exists(_.secretKey.getEncoded.length == 32),
          dpopNonceSettings.previousKeys.size == 1,
          serviceConfig.auth.mtlsForwardedCertHeader.contains("X-Forwarded-Client-Cert"),
          serviceConfig.auth.mtlsTrustedProxies.size == 2,
          !serviceConfig.toString.contains(key)
        )
      }
    },
    refused("an unknown nonce mode", "DPOP_NONCE_MODE = sometimes", "mode"),
    refused("a nonce key that is not base64", "DPOP_NONCE_KEY = \"%%%\"", "key"),
    refused(
      "a nonce key of the wrong length",
      "DPOP_NONCE_KEY = \"c2hvcnQ=\"",
      "16, 24 or 32 bytes"
    ),
    refused("a blank nonce key", "DPOP_NONCE_KEY = \" \"", "key"),
    refused(
      "proxies that are not addresses",
      "AUTH_MTLS_TRUSTED_PROXIES = \"proxy.example\"",
      "'proxy.example' is not a CIDR block"
    ),
    refused(
      "a certificate header without proxies",
      "AUTH_MTLS_FORWARDED_CERT_HEADER = X-Forwarded-Client-Cert",
      "mtls-trusted-proxies is empty"
    ),
    test("reads the introspection client, and never prints its key") {
      val key = new ECKeyGenerator(Curve.P_256).generate()
      shipped(
        s"""$introspecting
           |AUTH_INTROSPECTION_CLIENT_AUTH = private-key-jwt
           |AUTH_INTROSPECTION_PRIVATE_KEY = \"\"\"${key.toJSONString}\"\"\"""".stripMargin
      ).map(serviceConfig =>
        assertTrue(
          serviceConfig.auth.introspection
            .endpointAndClient(serviceConfig.auth.issuer)
            .exists(_.isDefined),
          !serviceConfig.toString.contains(key.getD.toString)
        )
      )
    },
    refused("introspection without a secret", introspecting, "introspection.client-secret"),
    refused(
      "introspection without a private key",
      s"$introspecting\nAUTH_INTROSPECTION_CLIENT_AUTH = private-key-jwt",
      "introspection.private-key"
    ),
    refused(
      "a public key to sign with",
      s"AUTH_INTROSPECTION_PRIVATE_KEY = \"\"\"${TestTokens.signingKey.toPublicJWK.toJSONString}\"\"\"",
      "must be a private"
    ),
    refused(
      "an http introspection endpoint",
      "AUTH_INTROSPECTION_ENDPOINT = \"http://issuer.example/introspect\"",
      "endpoint"
    ),
    refused(
      "unknown client authentication",
      "AUTH_INTROSPECTION_CLIENT_AUTH = none",
      "client-auth"
    ),
    refused("no Redis nodes", "app.redis.nodes = []", "nodes"),
    refused(
      "two standalone nodes",
      "app.redis.nodes = [ { host = a, port = 1 }, { host = b, port = 2 } ]",
      "standalone mode expects exactly one node"
    ),
    refused(
      "a cluster with a database",
      "REDIS_MODE = cluster, app.redis.database = 1",
      "cluster mode only supports database 0"
    )
  )

}
