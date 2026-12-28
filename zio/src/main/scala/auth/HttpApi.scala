package auth

import java.util.concurrent.atomic.AtomicInteger

import app.http.{RequestIds, ServerTracing}
import zio.*
import zio.http.*
import zio.telemetry.opentelemetry.tracing.Tracing

/**
  * The HTTP surface on zio-http, mirroring `app.http.HttpApi` + `app.http.Server`: open `/health`
  * and `/ready`, the protected `/me`, and the same outer layers in the same order —
  *
  * {{{
  *   load shedding  ->  request timeout  ->  request id  ->  server span  ->  routes (+ auth)
  * }}}
  *
  * One difference from the http4s service, not on the request path being compared: `/ready` reports
  * on the revocation feed only, not on a database.
  */
object HttpApi {

  val ProbePaths: Set[String] = Set("/health", "/ready")

  /**
    * @param isReady
    *   the check behind `/ready`: whether this node can judge revocations
    * @param draining
    *   whether the node is shutting down ([[app.http.ReadinessDrain]]): `/ready` fails, and every
    *   other route still answers
    * @param tracing
    *   opens a server span per request; `None` opens none
    * @param shed
    *   run for every request refused by load shedding
    */
  def routes(
      authentication: AccessTokenAuth,
      httpSettings: HttpSettings,
      isReady: UIO[Boolean] = ZIO.succeed(true),
      draining: UIO[Boolean] = ZIO.succeed(false),
      tracing: Option[Tracing] = None,
      shed: UIO[Unit] = ZIO.unit
  ): Routes[Any, Response] = {
    val open = Routes(
      Method.GET / "health" -> handler(Response.text("ok")),
      Method.GET / "ready"  -> handler(
        draining.zipWith(isReady) { (stopping, ready) =>
          if (stopping) notReady("shutting down")
          else if (ready) Response.text("ready")
          else notReady("the revocation feed is not current")
        }
      )
    )
    val secured = authentication.middleware(
      Routes(
        Method.GET / "me" -> handler { (_: Request) =>
          withContext((context: AuthContext) => Response.text(s"sub=${context.subject}"))
        }
      )
    )

    val inFlight = new AtomicInteger(0)
    (open ++ secured).transform(handler =>
      limitInFlight(inFlight, httpSettings.maxInFlight, shed)(
        withTimeout(Duration.fromScala(httpSettings.requestTimeout))(
          withRequestId(tracing.fold(handler)(ServerTracing.traceRequests(_, ProbePaths)(handler)))
        )
      )
    )
  }

  private def notReady(reason: String): Response =
    Response.text(reason).status(Status.ServiceUnavailable)

  type RequestHandler = Handler[Any, Response, Request, Response]

  // Each wrapper calls the handler it wraps, which runs in the request's scope;
  // `Handler.scoped` hands that requirement back to zio-http, which provides it.

  /**
    * Reuse a safe inbound `X-Request-ID` or mint one (the shared [[app.http.RequestIds]] rules),
    * set it on the request and echo it on the response.
    */
  def withRequestId(handler: RequestHandler): RequestHandler =
    Handler.scoped[Any](Handler.fromFunctionZIO[Request] { request =>
      ZIO.suspendSucceed {
        val id = request.headers
          .rawHeaders(RequestIds.HeaderName)
          .headOption
          .flatMap(RequestIds.accept)
          .getOrElse(RequestIds.newId())
        val identified = request.updateHeaders(
          _.removeHeader(RequestIds.HeaderName)
            .addHeader(RequestIds.HeaderName, id)
        )
        handler(identified)
          .map(_.addHeader(RequestIds.HeaderName, id))
          .mapError(_.addHeader(RequestIds.HeaderName, id))
      }
    })

  /**
    * Past `limit`, the client gets `503` and the handler is interrupted.
    */
  def withTimeout(limit: Duration)(handler: RequestHandler): RequestHandler =
    Handler.scoped[Any](Handler.fromFunctionZIO[Request] { request =>
      handler(request).timeout(limit).map(_.getOrElse(Response.status(Status.ServiceUnavailable)))
    })

  /**
    * At most `max` requests in flight; the excess gets an immediate `503` + `Retry-After: 1`. Probe
    * paths are exempt (see `app.http.LoadShedding`).
    */
  def limitInFlight(inFlight: AtomicInteger, max: Int, shed: UIO[Unit] = ZIO.unit)(
      handler: RequestHandler
  ): RequestHandler =
    Handler.scoped[Any](Handler.fromFunctionZIO[Request] { request =>
      if (ProbePaths.contains(request.path.encode)) handler(request)
      else
        ZIO.suspendSucceed {
          if (inFlight.incrementAndGet() > max) {
            inFlight.decrementAndGet()
            shed.as(
              Response(
                status = Status.ServiceUnavailable,
                headers = Headers("Retry-After" -> "1", "Cache-Control" -> "no-store")
              )
            )
          } else handler(request).ensuring(ZIO.succeed(inFlight.decrementAndGet()))
        }
    })

}
