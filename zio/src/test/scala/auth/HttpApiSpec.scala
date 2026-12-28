package auth

import java.util.concurrent.atomic.AtomicInteger

import scala.concurrent.duration.{FiniteDuration, MINUTES}

import com.nimbusds.jose.jwk.{JWK, JWKSelector}
import com.nimbusds.jose.jwk.source.JWKSource
import com.nimbusds.jose.proc.SecurityContext
import zio.{durationInt, Promise, Ref, Task, ZIO}
import zio.http.*
import zio.test.*

/**
  * The layers around the ZIO middleware, and its verified-token cache.
  */
object HttpApiSpec extends ZIOSpecDefault {

  import TestTokens.*

  private def call(handler: HttpApi.RequestHandler, request: Request): Task[Response] =
    ZIO.scoped(handler.runZIO(request).merge)

  private def get(path: String): Request = Request.get(URL(Path.decode(path)))

  private def ids(response: Response): List[String] =
    response.headers.rawHeaders("X-Request-ID").toList

  private val ok: HttpApi.RequestHandler = Handler.succeed(Response.text("ok"))

  def spec = suite("HttpApi")(
    test("request id: a safe inbound id is echoed, an unsafe one is replaced") {
      val handler = HttpApi.withRequestId(ok)
      for {
        safe     <- call(handler, get("/").addHeader("X-Request-ID", "abc-123"))
        injected <- call(handler, get("/").addHeader("X-Request-ID", "a\nb"))
      } yield assertTrue(
        ids(safe) == List("abc-123"),
        ids(injected).size == 1,
        ids(injected).forall(_.matches("[0-9a-f-]{36}"))
      )
    },
    test("load shedding: with the only permit held, the next request is shed and probes are not") {
      val inFlight = new AtomicInteger(0)
      for {
        entered <- Promise.make[Nothing, Unit]
        release <- Promise.make[Nothing, Unit]
        stalled  = Handler.fromZIO(entered.succeed(()) *> release.await.as(Response.text("ok")))
        handler  = HttpApi.limitInFlight(inFlight, max = 1)(stalled)
        held    <- call(handler, get("/me")).fork
        _       <- entered.await // the only permit is now taken
        shed    <- call(handler, get("/me"))
        probe   <- call(HttpApi.limitInFlight(inFlight, max = 1)(ok), get("/health"))
        _       <- release.succeed(())
        served  <- held.join
      } yield assertTrue(
        shed.status.code == 503,
        shed.headers.rawHeaders("Retry-After").toList == List("1"),
        probe.status.code == 200,
        served.status.code == 200,
        inFlight.get == 0 // every permit returned
      )
    },
    test("timeout: a response still missing at the limit becomes 503, and its handler stops") {
      for {
        entered     <- Promise.make[Nothing, Unit]
        interrupted <- Promise.make[Nothing, Unit]
        stalled      = Handler.fromZIO(
                    (entered.succeed(()) *> ZIO.never).onInterrupt(interrupted.succeed(()))
                  )
        waiting  <- call(HttpApi.withTimeout(10.seconds)(stalled), get("/me")).fork
        _        <- entered.await
        _        <- TestClock.adjust(9.seconds)
        early    <- waiting.poll
        _        <- TestClock.adjust(1.second)
        response <- waiting.join
        stopped  <- interrupted.isDone
      } yield assertTrue(early.isEmpty, response.status.code == 503, stopped)
    },
    test("a reused token is verified once, then served from the cache") {
      val lookups  = new AtomicInteger(0)
      val counting = new JWKSource[SecurityContext] {
        def get(selector: JWKSelector, context: SecurityContext): java.util.List[JWK] = {
          val _ = lookups.incrementAndGet()
          keySource.get(selector, context)
        }
      }
      val accessTokenValidator =
        new AccessTokenValidator(config, counting, TokenDenylist.none, new AuthEvents())
      val token = sign(claims())
      for {
        first  <- accessTokenValidator.validate(token)
        second <- accessTokenValidator.validate(token)
      } yield assertTrue(first.isRight, second.isRight, lookups.get == 1)
    },
    test("an unreachable revocation store fails closed, and is asked again next time") {
      for {
        calls        <- Ref.make(0)
        tokenDenylist = new TokenDenylist {
                          def isRevoked(tokenId: String): Task[Boolean] =
                            calls.updateAndGet(_ + 1).flatMap { call =>
                              if (call == 1) ZIO.fail(new RuntimeException("blip"))
                              else ZIO.succeed(false)
                            }
                        }
        accessTokenValidator =
          new AccessTokenValidator(
            config,
            keySource,
            TokenDenylist.cached(tokenDenylist, FiniteDuration(1, MINUTES), 100L),
            new AuthEvents()
          )
        token   = sign(claims(jti = Some("jti-blip")))
        first  <- accessTokenValidator.validate(token)
        second <- accessTokenValidator.validate(token)
        asked  <- calls.get
      } yield assertTrue(
        first.left.toOption.exists {
          case AuthError.ValidationUnavailable => true
          case _                               => false
        },
        second.isRight,
        asked == 2 // the failure was not cached
      )
    }
  )

}
