package app.config

import munit.FunSuite
import pureconfig.ConfigSource

/**
  * Boot-time configuration invariants: a bad deployment value must fail the boot (loader forces
  * every conversion), never the first request. Exercises the full `app.*` tree including the DPoP
  * nonce and introspection settings shared with the Play stack.
  */
class AppConfigSpec extends FunSuite {

  /**
    * 32 zero bytes, base64 — valid AES-256 key material for tests.
    */
  private val testKeyB64 =
    java.util.Base64.getEncoder.encodeToString(new Array[Byte](32))

  private def load(authBlock: String): AppConfig =
    ConfigSource
      .string(s"""
        app {
          http {
            host = "0.0.0.0"
            port = 8080
            idle-timeout = 60 seconds
            shutdown-timeout = 30 seconds
            max-connections = 1024
            max-in-flight = 1024
            request-timeout = 10 seconds
            drain-delay = 5 seconds
          }
          db {
            host = localhost
            port = 5432
            name = auth
            user = auth
            password = pw
            max-pool-size = 10
            connect-timeout = 5 seconds
            max-lifetime = 30 minutes
            leak-detection-threshold = 10 seconds
            migrate-on-start = true
            baseline-on-migrate = false
          }
          auth {
            issuer = "https://as.test.example"
            audience = "https://api.test.example"
            jwks-uri = "https://as.test.example/jwks"
            cache {
              verified-tokens = 100000
              verified-token-ttl = 5 minutes
              revocation-ttl = 1 second
            }
            mtls-trusted-proxies = ""
            $authBlock
          }
          redis {
            mode = standalone
            nodes = [ { host = "localhost", port = 6379 } ]
            username = "default"
            database = 0
            tls = false
            client-name = "auth-middleware"
            connect-timeout = 10 seconds
            ping-interval = 60 seconds
            ping-timeout = 30 seconds
            command-timeout = 250 milliseconds
          }
          store {
            backend = postgres
            postgres {
              sessions = 16
              command-timeout = 250 milliseconds
              synchronous-commit = false
              max-batch = 256
              sweep-interval = 30 seconds
              sweep-batch = 1000
            }
          }
          revocation.kafka {
            enabled = true
            bootstrap-servers = "kafka:9092"
            topic = "auth.token-invalidations"
            max-token-lifetime = 1 hour
            max-staleness = 30 seconds
            freshness-check-interval = 1 second
            retry-backoff = 2 seconds
            properties { "security.protocol" = "SASL_SSL" }
          }
        }
      """)
      .at("app")
      .loadOrThrow[AppConfig]

  private val dpopOn =
    s"""dpop { enabled = true, nonce { enabled = true, mode = stateless, key = "$testKeyB64", previous-keys = [], lifetime = 5 minutes } }"""

  private val introspectionOff =
    """introspection { enabled = false, cache-ttl = 10 seconds, request-timeout = 2 seconds, client-auth = client-secret-basic, jwt-response = false }"""

  test("full config loads; nonce key decodes; disabled introspection is None") {
    val appConfig = load(s"$dpopOn\n$introspectionOff")
    val _         = appConfig.auth.toAccessTokenConfig // AccessTokenConfig.require holds
    assert(appConfig.auth.dpop.enabled)
    assert(appConfig.auth.dpop.nonce.decodedKey.isDefined)
    assertEquals(appConfig.auth.dpop.nonce.decodedPreviousKeys, Nil)
    assertEquals(appConfig.auth.introspectionConfig, None)
    assertEquals(appConfig.store.backend, StoreBackend.Postgres)
    assertEquals(appConfig.revocation.kafka.properties.keySet, Set("security.protocol"))
  }

  test(
    "absent nonce key is allowed (ephemeral fallback is a wiring decision)"
  ) {
    val appConfig = load(
      s"""dpop { enabled = true, nonce { enabled = true, mode = stateless, previous-keys = [], lifetime = 5 minutes } }
         $introspectionOff"""
    )
    assertEquals(appConfig.auth.dpop.nonce.decodedKey, None)
  }

  test("a nonce key of invalid length fails the boot-time conversion") {
    val shortKey =
      java.util.Base64.getEncoder.encodeToString(new Array[Byte](7))
    val appConfig = load(
      s"""dpop { enabled = true, nonce { enabled = true, mode = stateless, key = "$shortKey", previous-keys = [], lifetime = 5 minutes } }
         $introspectionOff"""
    )
    intercept[IllegalArgumentException](appConfig.auth.dpop.nonce.decodedKey)
  }

  test(
    "enabled introspection without an endpoint fails the boot-time conversion"
  ) {
    val appConfig = load(
      s"""$dpopOn
         introspection { enabled = true, cache-ttl = 10 seconds, request-timeout = 2 seconds, client-auth = client-secret-basic, jwt-response = false }"""
    )
    intercept[IllegalArgumentException](
      appConfig.auth.introspectionConfig
    )
  }

  test("complete introspection settings convert with https enforced") {
    val appConfig = load(
      s"""$dpopOn
         introspection {
           enabled = true
           endpoint = "https://as.test.example/introspect"
           client-id = "rs-client"
           client-secret = "s3cret"
           cache-ttl = 10 seconds
           request-timeout = 2 seconds, client-auth = client-secret-basic, jwt-response = false
         }"""
    )
    val introspectionConfig = appConfig.auth.introspectionConfig
    assert(introspectionConfig.isDefined)
    assertEquals(introspectionConfig.get.introspectionClient.clientId, "rs-client")
  }

  test("a forwarded client-certificate header without trusted proxies fails the boot") {
    val error = intercept[Throwable](
      load(s"""$dpopOn
              $introspectionOff
              mtls-forwarded-cert-header = "X-Forwarded-Client-Cert"""")
    )
    assert(Option(error.getMessage).exists(_.contains("mtls-trusted-proxies")), error.toString)
  }

  test("with trusted proxies the header is accepted; a malformed block fails the boot") {
    val appConfig = load(s"""$dpopOn
                       $introspectionOff
                       mtls-forwarded-cert-header = "X-Forwarded-Client-Cert"
                       mtls-trusted-proxies = "10.0.0.0/8, fd00::/8"""")
    assertEquals(appConfig.auth.trustedProxies.size, 2)
    intercept[Throwable](load(s"""$dpopOn
                                 $introspectionOff
                                 mtls-trusted-proxies = "10.0.0.0/33""""))
  }

}
