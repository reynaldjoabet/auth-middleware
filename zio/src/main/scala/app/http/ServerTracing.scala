package app.http

import io.opentelemetry.api.common.Attributes
import io.opentelemetry.api.trace.{SpanKind, StatusCode}
import zio.http.{Handler, Headers, Request, Response}
import zio.telemetry.opentelemetry.context.IncomingContextCarrier
import zio.telemetry.opentelemetry.tracing.{StatusMapper, Tracing}
import zio.telemetry.opentelemetry.tracing.propagation.TraceContextPropagator

/**
  * A server span per request, the same as the http4s service's: it continues the caller's trace
  * when the request carries W3C `traceparent` headers, and the spans of the auth path are its
  * children.
  *
  * The name is the request method alone: the path has too many values for a span name, and travels
  * as the `url.path` attribute. Probe endpoints get no span, or they would be most of the traces.
  */
object ServerTracing {

  private type RequestHandler = Handler[Any, Response, Request, Response]

  def traceRequests(tracing: Tracing, excludedPaths: Set[String])(
      handler: RequestHandler
  ): RequestHandler =
    Handler.scoped[Any](Handler.fromFunctionZIO[Request] { request =>
      if (excludedPaths.contains(request.path.encode)) handler(request)
      else
        tracing.extractSpan(
          TraceContextPropagator.default,
          carrierOf(request.headers),
          request.method.name,
          SpanKind.SERVER,
          attributesOf(request),
          // A response in the error channel is a response all the same; only a
          // 5xx fails the span.
          StatusMapper.both(
            StatusMapper.failureNoException[Response](statusOf),
            StatusMapper.successNoDescription[Response](statusOf)
          )
        )(handler(request).tapBoth(record(tracing, _), record(tracing, _)))
    })

  private def record(tracing: Tracing, response: Response) =
    tracing.setAttribute("http.response.status_code", response.status.code.toLong)

  private def statusOf(response: Response): StatusCode =
    if (response.status.code >= 500) StatusCode.ERROR else StatusCode.UNSET

  private def attributesOf(request: Request): Attributes = {
    val attributes = Attributes
      .builder()
      .put("http.request.method", request.method.name)
      .put("url.path", request.path.encode)
    // The id a caller can quote in a support ticket.
    request.headers
      .rawHeader(RequestIds.HeaderName)
      .fold(attributes)(attributes.put("http.request.id", _))
      .build()
  }

  private def carrierOf(headers: Headers): IncomingContextCarrier[Headers] =
    new IncomingContextCarrier[Headers] {
      val kernel: Headers                                         = headers
      def getAllKeys(carrier: Headers): Iterable[String]          = carrier.map(_.headerName)
      def getByKey(carrier: Headers, key: String): Option[String] = carrier.rawHeader(key)
    }

}
