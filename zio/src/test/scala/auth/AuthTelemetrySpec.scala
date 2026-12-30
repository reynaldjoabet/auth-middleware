package auth

import java.time.Instant

import scala.jdk.CollectionConverters.*

import app.http.ServerTracing
import auth.revocation.IntrospectionResult
import io.opentelemetry.api.common.AttributeKey
import io.opentelemetry.api.trace.{SpanKind, StatusCode}
import io.opentelemetry.api.OpenTelemetry as OpenTelemetryApi
import io.opentelemetry.sdk.metrics.SdkMeterProvider
import io.opentelemetry.sdk.testing.exporter.{InMemoryMetricReader, InMemorySpanExporter}
import io.opentelemetry.sdk.trace.`export`.SimpleSpanProcessor
import io.opentelemetry.sdk.trace.data.SpanData
import io.opentelemetry.sdk.trace.SdkTracerProvider
import io.opentelemetry.sdk.OpenTelemetrySdk
import zio.{Scope, Task, UIO, ZIO, ZLayer}
import zio.http.{Handler, Path, Request, Response, Status, URL}
import zio.telemetry.opentelemetry.metrics.Meter
import zio.telemetry.opentelemetry.tracing.Tracing
import zio.telemetry.opentelemetry.OpenTelemetry
import zio.test.*

/**
  * The metrics and spans as an exporter receives them.
  */
object AuthTelemetrySpec extends ZIOSpecDefault {

  import TestTokens.*

  private final case class Recorded(
      telemetry: AuthTelemetry,
      tracing: Tracing,
      reader: InMemoryMetricReader,
      exporter: InMemorySpanExporter
  ) {

    def spans: UIO[List[SpanData]] =
      ZIO.succeed(exporter.getFinishedSpanItems.asScala.toList)

    /**
      * How many measurements a histogram or counter has, by the value of `attribute`.
      */
    def counts(metric: String, attribute: String): UIO[Map[String, Long]] =
      ZIO.succeed {
        val key = AttributeKey.stringKey(attribute)
        reader
          .collectAllMetrics()
          .asScala
          .toList
          .filter(_.getName == metric)
          .flatMap(data =>
            data.getHistogramData.getPoints.asScala
              .map(metricPoint => metricPoint.getAttributes.get(key) -> metricPoint.getCount) ++
              data.getLongSumData.getPoints.asScala
                .map(metricPoint => metricPoint.getAttributes.get(key) -> metricPoint.getValue)
          )
          .toMap
      }

  }

  // A def: every test has its own exporters.
  private def recorded: ZIO[Scope, Throwable, Recorded] = {
    val reader   = InMemoryMetricReader.create()
    val exporter = InMemorySpanExporter.create()
    val sdk      = OpenTelemetrySdk
      .builder()
      .setMeterProvider(SdkMeterProvider.builder().registerMetricReader(reader).build())
      .setTracerProvider(
        SdkTracerProvider.builder().addSpanProcessor(SimpleSpanProcessor.create(exporter)).build()
      )
      .build()
    for {
      layers <- ZLayer
                  .make[Tracing & Meter](
                    ZLayer.succeed[OpenTelemetryApi](sdk),
                    OpenTelemetry.contextZIO,
                    OpenTelemetry.tracing("test"),
                    OpenTelemetry.metrics("test")
                  )
                  .build
      telemetry <- AuthTelemetry.make(layers.get[Tracing], layers.get[Meter], sdk)
    } yield Recorded(telemetry, layers.get[Tracing], reader, exporter)
  }

  private def validator(recorded: Recorded, tokenDenylist: TokenDenylist) =
    new AccessTokenValidator(
      config,
      keySource,
      recorded.telemetry.instrumentDenylist(tokenDenylist),
      new AuthEvents(recorded.telemetry),
      telemetry = recorded.telemetry
    )

  private def failing(span: SpanData): Boolean = span.getStatus.getStatusCode == StatusCode.ERROR

  private def get(path: String): Request = Request.get(URL(Path.decode(path)))

  private given CanEqual[StatusCode, StatusCode] = CanEqual.derived
  private given CanEqual[SpanKind, SpanKind]     = CanEqual.derived

  def spec = suite("AuthTelemetry")(
    test("counts and times a validation by its outcome; a rejection is not a failed span") {
      for {
        recorded  <- recorded
        accepting  = validator(recorded, TokenDenylist.none)
        _         <- accepting.validate(sign(claims()))
        _         <- accepting.validate("not a token")
        decisions <- recorded.counts("auth.decisions", "auth.outcome")
        timed     <- recorded.counts("auth.validation.duration", "auth.outcome")
        lookups   <- recorded.counts("auth.denylist.duration", "auth.denylist.outcome")
        spans     <- recorded.spans
      } yield assertTrue(
        decisions.get("success").contains(1L),
        decisions.values.sum == 2L,
        timed == decisions,
        lookups == Map("allowed" -> 1L),
        spans.map(_.getName).toSet == Set("auth.validate_token", "auth.denylist.check"),
        !spans.exists(failing)
      )
    },
    test("a store that can't answer fails its span and the validation's") {
      val down: TokenDenylist = _ => ZIO.fail(new RuntimeException("down"))
      for {
        recorded <- recorded
        _        <- validator(recorded, down).validate(sign(claims()))
        lookups  <- recorded.counts("auth.denylist.duration", "auth.denylist.outcome")
        spans    <- recorded.spans
      } yield assertTrue(lookups == Map("error" -> 1L), spans.size == 2, spans.forall(failing))
    },
    test("introspection is timed by its answer") {
      for {
        recorded <- recorded
        _        <- recorded.telemetry.measureIntrospection(ZIO.succeed(IntrospectionResult.Inactive))
        _        <- recorded.telemetry.measureIntrospection(ZIO.succeed(IntrospectionResult.Unavailable))
        answers  <- recorded.counts("auth.introspection.duration", "auth.introspection.result")
        failures <- recorded.spans.map(_.count(failing))
      } yield assertTrue(answers == Map("inactive" -> 1L, "unavailable" -> 1L), failures == 1)
    },
    test("key fetches and the token cache are counted") {
      for {
        recorded <- recorded
        _         = recorded.telemetry
              .instrumentJwksRetriever(_ => null)
              .retrieveResource(
                java.net.URI.create("https://issuer.example/jwks").toURL
              )
        _        = recorded.telemetry.countJwksEvent("outage")
        _        = recorded.telemetry.verifiedTokenCacheStats.foreach(_.recordHits(3))
        fetches <- recorded.counts("auth.jwks.fetch.duration", "auth.jwks.outcome")
        events  <- recorded.counts("auth.jwks.events", "auth.jwks.event")
        cache   <- recorded.counts("auth.token_cache.lookups", "result")
      } yield assertTrue(
        fetches == Map("success" -> 1L),
        events == Map("outage" -> 1L),
        cache.get("hit").contains(3L)
      )
    },
    test("a request's span joins the caller's trace, holds the spans inside, and fails on a 5xx") {
      val caller = "0af7651916cd43dd8448eb211c80319c"
      for {
        recorded <- recorded
        inside    = Handler.fromZIO(
                   recorded.telemetry
                     .measureIntrospection(ZIO.succeed(IntrospectionResult.Active))
                     .as(Response.status(Status.ServiceUnavailable))
                 )
        traced = ServerTracing.traceRequests(recorded.tracing, HttpApi.ProbePaths)(inside)
        call   = (request: Request) => ZIO.scoped(traced.runZIO(request).merge): Task[Response]
        _     <- call(get("/me").addHeader("traceparent", s"00-$caller-b7ad6b7169203331-01"))
        spans <- recorded.spans
        server = spans.filter(_.getKind == SpanKind.SERVER)
        _     <- call(get("/health"))
        after <- recorded.spans
      } yield assertTrue(
        server.map(_.getName) == List("GET"),
        server.forall(failing),
        server.map(_.getAttributes.get(AttributeKey.longKey("http.response.status_code")).toLong) ==
          List(503L),
        server.map(_.getAttributes.get(AttributeKey.stringKey("url.path"))) == List("/me"),
        spans.size == 2,
        spans.forall(_.getTraceId == caller),
        spans.filterNot(_.getKind == SpanKind.SERVER).map(_.getParentSpanId) ==
          server.map(_.getSpanId),
        // The probe adds the introspection span of `inside`, and no server span.
        after.count(_.getKind == SpanKind.SERVER) == 1
      )
    }
  ) @@ TestAspect.before(TestClock.setTime(Instant.now()))

}
