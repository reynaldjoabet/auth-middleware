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
      val exchange = introspectionConfig.exchange
      val cache    = Option.when(introspectionConfig.cacheTtl > Duration.Zero)(
        Caffeine
          .newBuilder()
          .expireAfterWrite(
            java.time.Duration.ofMillis(introspectionConfig.cacheTtl.toMillis)
          )
          .maximumSize(introspectionConfig.cacheMaxEntries)
          .build[String, Result]()
      )

      val inFlight = new ConcurrentHashMap[String, Deferred[F, Result]]()

      new TokenIntrospection[F] {

        def check(rawToken: String): F[Result] =
          Async[F]
            .delay {
              val key = TokenVerification.tokenKey(rawToken)
              (key, cache.flatMap(c => Option(c.getIfPresent(key))))
            }
            .flatMap {
              case (_, Some(cached)) => cached.pure[F]
              case (key, None)       => coalesced(key, rawToken)
            }

        // The first caller for `key` becomes the leader and does the round
        // trip; the rest await its Deferred. The leader always completes it
        // (Unavailable if cancelled — followers then fail closed, not hang)
        // and always clears the slot.
        private def coalesced(key: String, rawToken: String): F[Result] =
          Deferred[F, Result].flatMap { mine =>
            Async[F].delay(Option(inFlight.putIfAbsent(key, mine))).flatMap {
              case Some(leader) => leader.get
              case None         =>
                introspect(rawToken)
                  .flatTap {
                    case definitive @ (Result.Active | Result.Inactive) =>
                      Async[F].delay(cache.foreach(_.put(key, definitive)))
                    case Result.Unavailable => Async[F].unit
                  }
                  .guaranteeCase {
                    case Outcome.Succeeded(result) => result.flatMap(mine.complete).void
                    case _                         => mine.complete(Result.Unavailable).void
                  }
                  .guarantee(Async[F].delay(inFlight.remove(key, mine)).void)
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
                .flatMap(body =>
                  Async[F].blocking(exchange.readResponse(response.status.code, body))
                )
            })
            .timeout(introspectionConfig.requestTimeout)
            .handleError(_ => Result.Unavailable)
      }
    }

}
