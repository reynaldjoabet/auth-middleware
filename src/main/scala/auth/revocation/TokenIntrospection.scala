package auth
package revocation

import java.util.concurrent.ConcurrentHashMap

import scala.concurrent.duration.*

import cats.effect.{Async, Deferred}
import cats.effect.kernel.Outcome
import cats.effect.syntax.monadCancel.*
import cats.effect.syntax.temporal.*
import cats.syntax.all.*

import auth.accesstoken.TokenVerification
import com.github.benmanes.caffeine.cache.Caffeine
import org.http4s.{Header, Method, Request, Uri, UrlForm}
import org.http4s.client.Client
import org.typelevel.ci.CIString

/**
  * Revocation checking via OAuth 2.0 Token Introspection (RFC 7662) — the Duende pattern for
  * revocation at a resource server: instead of every RS maintaining a shared denylist (Redis), ask
  * the authorization server, which already owns revocation state. This removes the last piece of
  * shared infrastructure from the middleware.
  *
  * Trade-offs, mirroring `@RequireOAuth2(introspect = true)` on the Java side and Duende's
  * guidance:
  *   - a network hop per (uncached) check — gate it on the sensitive route groups rather than the
  *     whole API if latency matters; construct one [[AccessTokenValidator]] with introspection for
  *     those routes and one without for the rest
  *   - failures are reported as [[Result.Unavailable]] and the validator fails closed (503,
  *     `Retry-After`) — a token we cannot prove active is not accepted
  *   - with `cacheTtl > 0` a positive result is reused, so revocation takes effect within
  *     `cacheTtl` at worst; set it to zero for hard real-time revocation at full network cost
  */
trait TokenIntrospection[F[_]] {

  /**
    * Ask the authorization server whether `rawToken` is still active.
    */
  def check(rawToken: String): F[TokenIntrospection.Result]
}

object TokenIntrospection {

  type Result = IntrospectionResult
  val Result = IntrospectionResult

  /**
    * @param endpoint
    *   the AS's introspection endpoint; https only — credentials and tokens transit this connection
    * @param introspectionClient
    *   this resource server's client id at the AS, and its client secret or signing key (RFC 7662
    *   requires the caller to authenticate, otherwise introspection is a token oracle)
    * @param responseVerifier
    *   with it, the AS is asked for a signed answer (RFC 9701) and no other is trusted; without it,
    *   plain JSON is accepted
    * @param cacheTtl
    *   how long a definitive answer (active / inactive) is reused for the same token. Bounds
    *   worst-case revocation latency; zero disables caching.
    * @param requestTimeout
    *   hard deadline for one introspection round trip. A stalled AS must not pin request threads:
    *   on expiry the check is [[Result.Unavailable]] and the caller fails closed.
    * @param cacheMaxEntries
    *   cap on cached answers (keys are SHA-256 hashes, ~100 bytes/entry)
    */
  final case class IntrospectionConfig(
      endpoint: Uri,
      introspectionClient: IntrospectionClient,
      responseVerifier: Option[IntrospectionResponseVerifier] = None,
      cacheTtl: FiniteDuration = 10.seconds,
      requestTimeout: FiniteDuration = 2.seconds,
      cacheMaxEntries: Long = 100_000L
  ) {

    require(
      endpoint.scheme.exists(_.value.equalsIgnoreCase("https")),
      "introspection endpoint must be https (client credentials and tokens transit it)"
    )
    require(introspectionClient.clientId.nonEmpty, "the client id must not be empty")
    require(
      introspectionClient match {
        case IntrospectionClient.Secret(_, secret)     => secret.nonEmpty
        case IntrospectionClient.SignedAssertion(_, _) => true
      },
      "the client secret must not be empty"
    )
    require(cacheTtl >= Duration.Zero, "cacheTtl must not be negative")
    require(requestTimeout > Duration.Zero, "requestTimeout must be positive")

    private[revocation] def exchange: IntrospectionExchange =
      new IntrospectionExchange(introspectionClient, responseVerifier)

  }

  /**
    * Production implementation over an http4s [[Client]] (reuse the app's pooled Ember client).
    * Definitive answers are cached in-process, keyed by SHA-256 of the token — raw tokens are never
    * retained. `Unavailable` is never cached, so a blip does not poison subsequent checks.
    *
    * Concurrent misses for the same token are coalesced: one request goes to the AS and every other
    * caller waits for its answer. Without that, a popular token whose cache entry expires under
    * load sends one introspection per in-flight request at the same instant.
    */
  def http4s[F[_]: Async](
      introspectionConfig: IntrospectionConfig,
      client: Client[F]
  ): F[TokenIntrospection[F]] =
    Async[F].delay {
      val exchange    = introspectionConfig.exchange
      val resultCache = Option.when(introspectionConfig.cacheTtl > Duration.Zero)(
        Caffeine
          .newBuilder()
          .expireAfterWrite(
            java.time.Duration.ofMillis(introspectionConfig.cacheTtl.toMillis)
          )
          .maximumSize(introspectionConfig.cacheMaxEntries)
          .build[String, Result]()
      )

      val inFlightChecks = new ConcurrentHashMap[String, Deferred[F, Result]]()

      new TokenIntrospection[F] {

        def check(rawToken: String): F[Result] =
          Async[F]
            .delay {
              val tokenKey = TokenVerification.tokenKey(rawToken)
              (tokenKey, resultCache.flatMap(cache => Option(cache.getIfPresent(tokenKey))))
            }
            .flatMap {
              case (_, Some(cachedResult)) => cachedResult.pure[F]
              case (tokenKey, None)        => coalesced(tokenKey, rawToken)
            }

        // The first caller registers a promise for this token. Concurrent callers await it.
        // On failure or cancellation, complete the promise with Unavailable before removing it.
        private def coalesced(tokenKey: String, rawToken: String): F[Result] =
          Deferred[F, Result].flatMap { newPromise =>
            Async[F].delay(Option(inFlightChecks.putIfAbsent(tokenKey, newPromise))).flatMap {
              case Some(existingPromise) => existingPromise.get
              case None                  =>
                introspect(rawToken)
                  .flatTap {
                    case definitiveResult @ (Result.Active | Result.Inactive) =>
                      Async[F].delay(resultCache.foreach(_.put(tokenKey, definitiveResult)))
                    case Result.Unavailable => Async[F].unit
                  }
                  .guaranteeCase {
                    case Outcome.Succeeded(resultEffect) =>
                      resultEffect.flatMap(newPromise.complete).void
                    case _ => newPromise.complete(Result.Unavailable).void
                  }
                  .guarantee(Async[F].delay(inFlightChecks.remove(tokenKey, newPromise)).void)
            }
          }

        private def introspect(rawToken: String): F[Result] =
          Async[F]
            .delay(
              Request[F](Method.POST, introspectionConfig.endpoint)
                .withEntity(UrlForm(exchange.form(rawToken)*))
                .putHeaders(
                  exchange.headers.map((name, value) => Header.Raw(CIString(name), value))*
                )
            )
            .flatMap(client.run(_).use { response =>
              response
                .as[String]
                .flatMap(responseBody =>
                  Async[F].blocking(exchange.readResponse(response.status.code, responseBody))
                )
            })
            .timeout(introspectionConfig.requestTimeout)
            .handleError(_ => Result.Unavailable)
      }
    }

}
