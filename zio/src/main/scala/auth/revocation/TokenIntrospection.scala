package auth
package revocation

import scala.concurrent.duration.FiniteDuration

import app.http.CommonHttpClient
import auth.accesstoken.TokenVerification
import com.github.benmanes.caffeine.cache.{Cache, Caffeine}
import zio.*
import zio.http.{Body, Header, Headers, MediaType, Request, URL}

/**
  * Asks the authorization server whether a token is still active (RFC 7662), so that a token
  * revoked there is refused here without shared state. It costs a network call for a token not
  * asked about recently.
  */
trait TokenIntrospection {
  def check(token: String): UIO[IntrospectionResult]
}

object TokenIntrospection {

  /**
    * Over HTTP, with the exchange shared with the http4s service ([[IntrospectionExchange]]).
    *
    * Definitive answers are kept for `cacheTtl`, which is how late a revocation can take effect;
    * zero keeps none. "Unavailable" is never kept. Requests that ask about the same token at the
    * same time share one call, or a popular token would send one per request each time its answer
    * expired. Tokens are kept only as SHA-256 hashes.
    */
  def make(
      httpClient: CommonHttpClient,
      endpoint: URL,
      exchange: IntrospectionExchange,
      cacheTtl: FiniteDuration,
      cacheMaxEntries: Long = 100_000L
  ): UIO[TokenIntrospection] =
    Ref.make(Map.empty[String, Promise[Nothing, IntrospectionResult]]).map { waiting =>
      val answers = Option.when(cacheTtl.length > 0)(
        Caffeine
          .newBuilder()
          .expireAfterWrite(java.time.Duration.ofNanos(cacheTtl.toNanos))
          .maximumSize(cacheMaxEntries)
          .build[String, IntrospectionResult]()
      )
      new HttpTokenIntrospection(httpClient, endpoint, exchange, answers, waiting)
    }

  private final class HttpTokenIntrospection(
      client: CommonHttpClient,
      endpoint: URL,
      exchange: IntrospectionExchange,
      answers: Option[Cache[String, IntrospectionResult]],
      waiting: Ref[Map[String, Promise[Nothing, IntrospectionResult]]]
  ) extends TokenIntrospection {

    def check(token: String): UIO[IntrospectionResult] =
      ZIO.suspendSucceed {
        val key = TokenVerification.tokenKey(token)
        answers.flatMap(cache => Option(cache.getIfPresent(key))) match {
          case Some(answer) => ZIO.succeed(answer)
          case None         => coalesced(key, token)
        }
      }

    // The first request for a token makes the call; the others wait for its
    // answer. It always gives one, "unavailable" if it was interrupted, so
    // that nobody waits forever.
    private def coalesced(key: String, token: String): UIO[IntrospectionResult] =
      ZIO.uninterruptibleMask { restore =>
        Promise.make[Nothing, IntrospectionResult].flatMap { mine =>
          waiting
            .modify(calls =>
              calls.get(key) match {
                case Some(theirs) => (Some(theirs), calls)
                case None         => (None, calls.updated(key, mine))
              }
            )
            .flatMap {
              case Some(theirs) => restore(theirs.await)
              case None         =>
                restore(introspect(token).tap(remember(key, _))).onExit(exit =>
                  waiting.update(_ - key) *>
                    mine.succeed(exit.getOrElse(_ => IntrospectionResult.Unavailable))
                )
            }
        }
      }

    private def remember(key: String, introspectionResult: IntrospectionResult): UIO[Unit] =
      ZIO
        .succeed(answers.foreach(_.put(key, introspectionResult)))
        .unless(
          introspectionResult == IntrospectionResult.Unavailable
        )
        .unit

    // Never sent twice: a POST may already have been handled.
    private def introspect(token: String): UIO[IntrospectionResult] =
      (for {
        form  <- ZIO.attempt(exchange.form(token))
        reply <- client.send(request(form)).mapError(unanswered)
        // Blocking: checking a signed answer may fetch the server's keys.
        introspectionResult <-
          ZIO.attemptBlocking(exchange.readResponse(reply.status.code, reply.body))
        _ <- (ZIO.logWarning("Introspection gave no usable answer") @@
               ZIOAspect.annotated("status", reply.status.code.toString))
               .when(introspectionResult == IntrospectionResult.Unavailable)
      } yield introspectionResult).catchAllCause(cause =>
        ZIO.logWarningCause("Introspection failed", cause).as(IntrospectionResult.Unavailable)
      )

    private def request(form: List[(String, String)]): Request =
      Request
        .post(endpoint, Body.fromURLEncodedForm(zio.http.Form.fromStrings(form*)))
        .addHeaders(Headers(exchange.headers.map((name, value) => Header.Custom(name, value))*))
        .addHeader(Header.ContentType(MediaType.application.`x-www-form-urlencoded`))

    private def unanswered(failure: CommonHttpClient.Failure): Throwable =
      failure match {
        case CommonHttpClient.Failure.NoAnswer(cause) => cause
        case CommonHttpClient.Failure.TimedOut        => new Exception("no answer in time")
        case CommonHttpClient.Failure.TooLarge        => new Exception("the answer is too large")
      }

  }

}
