package auth

import com.typesafe.config.ConfigFactory
import zio.{Config, IO}
import zio.config.typesafe.TypesafeConfigProvider
import zio.test.*

object ServiceConfigSpec extends ZIOSpecDefault {

  /**
    * The `application.conf` the service ships, with `settings` (HOCON) in place of the environment.
    */
  private def shipped(settings: String = ""): IO[Config.Error, ServiceConfig] =
    ServiceConfig.from(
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

  private def refused(name: String, settings: String, path: String) =
    test(s"refuses $name, naming the key") {
      shipped(settings).flip.map(error => assertTrue(error.toString.contains(path)))
    }

  def spec = suite("ServiceConfig")(
    test("reads every value of the shipped application.conf") {
      shipped().map { cfg =>
        assertTrue(
          cfg.logLevel.name == "INFO",
          cfg.http.host == "0.0.0.0",
          cfg.http.port == 8080,
          cfg.http.idleTimeout.toSeconds == 60L,
          cfg.http.shutdownTimeout.toSeconds == 20L,
          cfg.http.maxInFlight == 1024,
          cfg.http.requestTimeout.toSeconds == 10L,
          cfg.auth.issuer.value == "https://issuer.example",
          cfg.auth.audience == "api",
          cfg.auth.jwksUri.value == "https://issuer.example/jwks",
          cfg.auth.cache.verifiedTokens == 100000L,
          cfg.auth.cache.verifiedTokenTtl.toMinutes == 5L,
          cfg.auth.toAccessTokenConfig.revocationCacheTtl.toMillis == 1000L,
          cfg.redis.mode == RedisMode.Standalone,
          cfg.redis.nodes.map(node => s"${node.host}:${node.port}") == List("localhost:6379"),
          cfg.redis.username == "default",
          cfg.redis.password.isEmpty,
          cfg.redis.database == 0,
          !cfg.redis.tls,
          cfg.redis.clientName == "auth-middleware-zio",
          cfg.redis.connectTimeout.toSeconds == 10L,
          cfg.redis.pingInterval.toSeconds == 60L,
          cfg.redis.pingTimeout.toSeconds == 30L,
          cfg.redis.commandTimeout.toMillis == 250L
        )
      }
    },
    // Optional or with a default: a wrong key name would go unnoticed above.
    test("reads the optional log level and password, and never prints the password") {
      shipped("LOG_LEVEL = debug, REDIS_PASSWORD = hunter2").map { cfg =>
        assertTrue(
          cfg.logLevel.name == "DEBUG",
          cfg.redis.password.map(_.stringValue).contains("hunter2"),
          !cfg.toString.contains("hunter2")
        )
      }
    },
    test("reads a cluster") {
      shipped(
        """REDIS_MODE = Cluster
          |app.redis.nodes = [ { host = a, port = 1 }, { host = b, port = 2 } ]""".stripMargin
      ).map(cfg => assertTrue(cfg.redis.mode == RedisMode.Cluster, cfg.redis.nodes.size == 2))
    },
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
