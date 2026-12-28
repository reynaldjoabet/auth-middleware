package auth

import java.net.URL
import java.util.concurrent.TimeUnit

import auth.revocation.IntrospectionResult
import com.github.benmanes.caffeine.cache.stats.{ConcurrentStatsCounter, StatsCounter}
import com.nimbusds.jose.jwk.source.{
  CachingJWKSetSource,
  OutageTolerantJWKSetSource,
  RetryingJWKSetSource
}
import com.nimbusds.jose.proc.SecurityContext
import com.nimbusds.jose.util.events.{Event, EventListener}
import com.nimbusds.jose.util.ResourceRetriever
import io.opentelemetry.api.common.{AttributeKey, Attributes}
import io.opentelemetry.api.trace.StatusCode
import io.opentelemetry.api.OpenTelemetry
import zio.*
import zio.telemetry.opentelemetry.metrics.{Counter, Histogram, Meter}
import zio.telemetry.opentelemetry.tracing.{StatusMapper, Tracing}

/**
  * What authentication decided, how long it took and which dependency took it, as OpenTelemetry
  * metrics and spans. The instruments and span names are those of the http4s service's
  * `AuthTelemetry` and `AuthEvents.otel`, so one dashboard serves both:
  *
  *   - `auth.decisions`, `auth.challenges`: outcomes, by the stable code
  *   - `auth.validation.duration`, `auth.denylist.duration`, `auth.introspection.duration`: also
  *     spans, so a slow request shows which of the three took the time
  *   - `auth.jwks.fetch.duration`, `auth.jwks.events`: key fetches and Nimbus's cache. Metrics
  *     only: Nimbus fetches keys on its own threads.
  *   - `auth.token_cache.lookups`, `auth.token_cache.evictions`: the verified-token cache
  *
  * A rejected token is a normal outcome, not a failed span; a dependency that can't answer is.
  * Attributes hold only codes from a short fixed list, never values from a token.
  */
trait AuthTelemetry {

  /**
    * Counts a decision; `outcome` is `success` or the code of an error.
    */
  def decided(outcome: String): UIO[Unit]

  /**
    * Counts a challenge such as `use_dpop_nonce`: routine, so apart from the failures.
    */
  def challenged(outcome: String): UIO[Unit]

  def validation(
      check: UIO[Either[AuthError, AuthContext]]
  ): UIO[Either[AuthError, AuthContext]]

  def denylist(tokenDenylist: TokenDenylist): TokenDenylist

  def introspection(check: UIO[IntrospectionResult]): UIO[IntrospectionResult]

  /**
    * Times real key fetches; never a cache hit.
    */
  def jwksRetriever(retriever: ResourceRetriever): ResourceRetriever

  /**
    * Counts an event of Nimbus's key source, called on its own threads.
    */
  def jwksEvent(name: String): Unit

  /**
    * Where the verified-token cache counts hits, misses and evictions.
    */
  def tokenCacheStats: Option[StatsCounter]

  final def jwksCacheListener
      : EventListener[CachingJWKSetSource[SecurityContext], SecurityContext] =
    event => jwksEvent(AuthTelemetry.cacheEventName(event))

  final def jwksRetryListener
      : EventListener[RetryingJWKSetSource[SecurityContext], SecurityContext] =
    _ => jwksEvent("retrial")

  final def jwksOutageListener
      : EventListener[OutageTolerantJWKSetSource[SecurityContext], SecurityContext] =
    _ => jwksEvent("outage")

}

object AuthTelemetry {

  /**
    * Records nothing.
    */
  val noop: AuthTelemetry = new AuthTelemetry {
    def decided(outcome: String): UIO[Unit]    = ZIO.unit
    def challenged(outcome: String): UIO[Unit] = ZIO.unit
    def validation(
        check: UIO[Either[AuthError, AuthContext]]
    ): UIO[Either[AuthError, AuthContext]]                                       = check
    def denylist(tokenDenylist: TokenDenylist): TokenDenylist                    = tokenDenylist
    def introspection(check: UIO[IntrospectionResult]): UIO[IntrospectionResult] = check
    def jwksRetriever(retriever: ResourceRetriever): ResourceRetriever           = retriever
    def jwksEvent(name: String): Unit                                            = ()
    def tokenCacheStats: Option[StatsCounter]                                    = None
  }

  // In seconds. The lower half resolves a local signature check; the upper half
  // a call stuck behind a timeout.
  private val DurationBuckets: Chunk[Double] =
    Chunk(0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0)

  private val Outcome             = AttributeKey.stringKey("auth.outcome")
  private val DenylistOutcome     = AttributeKey.stringKey("auth.denylist.outcome")
  private val IntrospectionAnswer = AttributeKey.stringKey("auth.introspection.result")
  private val FetchOutcome        = AttributeKey.stringKey("auth.jwks.outcome")
  private val JwksEvent           = AttributeKey.stringKey("auth.jwks.event")
  private val CacheResult         = AttributeKey.stringKey("result")

  /**
    * @param openTelemetry
    *   for the key fetches, which are recorded from Nimbus's threads with the plain Java API
    */
  def make(
      tracing: Tracing,
      meter: Meter,
      openTelemetry: OpenTelemetry
  ): RIO[Scope, AuthTelemetry] = {
    def duration(name: String, description: String): UIO[Histogram[Double]] =
      meter.histogramDouble(name, Some("s"), Some(description), Some(DurationBuckets))
    for {
      decisions <- meter.counterLong(
                     "auth.decisions",
                     description = Some("Authentication decisions, by stable outcome code")
                   )
      challenges <- meter.counterLong(
                      "auth.challenges",
                      description = Some("Protocol challenges issued (routine flow, not failures)")
                    )
      validation    <- duration("auth.validation.duration", "Access token validation")
      denylist      <- duration("auth.denylist.duration", "Revocation denylist lookup")
      introspection <- duration("auth.introspection.duration", "RFC 7662 introspection call")
      stats          = new ConcurrentStatsCounter()
      // Read from Caffeine's own counters only when metrics are collected.
      _ <- meter.observableCounterLong(
             "auth.token_cache.lookups",
             description = Some("Verified-token cache lookups, by result")
           )(measured =>
             ZIO
               .succeed(stats.snapshot())
               .flatMap(seen =>
                 measured.record(seen.hitCount, Attributes.of(CacheResult, "hit")) *>
                   measured.record(seen.missCount, Attributes.of(CacheResult, "miss"))
               )
           )
      _ <- meter.observableCounterLong(
             "auth.token_cache.evictions",
             description = Some("Verified tokens evicted for size (not expiry)")
           )(measured =>
             ZIO.succeed(stats.snapshot()).flatMap(seen => measured.record(seen.evictionCount))
           )
    } yield new Live(
      tracing,
      decisions,
      challenges,
      validation,
      denylist,
      introspection,
      new JwksInstruments(openTelemetry),
      stats
    )
  }

  private final class JwksInstruments(openTelemetry: OpenTelemetry) {

    private val meter = openTelemetry.getMeter("auth")

    private val fetches = meter
      .histogramBuilder("auth.jwks.fetch.duration")
      .setUnit("s")
      .setDescription("JWKS HTTP fetch")
      .setExplicitBucketBoundariesAdvice(
        java.util.Arrays.asList(DurationBuckets.map(Double.box)*)
      )
      .build()

    private val events = meter
      .counterBuilder("auth.jwks.events")
      .setDescription("JWKS key source lifecycle events, by stable event name")
      .build()

    def fetched(outcome: String, nanos: Long): Unit =
      fetches.record(nanos / 1e9, Attributes.of(FetchOutcome, outcome))

    def happened(event: String): Unit = events.add(1L, Attributes.of(JwksEvent, event))

  }

  private final class Live(
      tracing: Tracing,
      decisions: Counter[Long],
      challenges: Counter[Long],
      validationDuration: Histogram[Double],
      denylistDuration: Histogram[Double],
      introspectionDuration: Histogram[Double],
      jwks: JwksInstruments,
      stats: StatsCounter
  ) extends AuthTelemetry {

    def decided(outcome: String): UIO[Unit] = decisions.inc(Attributes.of(Outcome, outcome))

    def challenged(outcome: String): UIO[Unit] = challenges.inc(Attributes.of(Outcome, outcome))

    def validation(
        check: UIO[Either[AuthError, AuthContext]]
    ): UIO[Either[AuthError, AuthContext]] =
      tracing.span(
        "auth.validate_token",
        statusMapper = StatusMapper.Success[Either[AuthError, AuthContext]] {
          case Left(AuthError.ValidationUnavailable) => StatusMapper.Result(StatusCode.ERROR)
        }
      )(measured(check, validationDuration, Outcome)(_.fold(outcomeCode, _ => "success")))

    def denylist(tokenDenylist: TokenDenylist): TokenDenylist = new TokenDenylist {

      override def subjects: Option[SubjectRevocations] = tokenDenylist.subjects

      def isRevoked(tokenId: String): Task[Boolean] =
        tracing.span(
          "auth.denylist.check",
          statusMapper = StatusMapper.failureNoException[Throwable](_ => StatusCode.ERROR)
        )(
          measured(tokenDenylist.isRevoked(tokenId).either, denylistDuration, DenylistOutcome)(
            _.fold(_ => "error", revoked => if (revoked) "revoked" else "allowed")
          ).absolve
        )

    }

    def introspection(check: UIO[IntrospectionResult]): UIO[IntrospectionResult] =
      tracing.span(
        "auth.introspection.check",
        statusMapper = StatusMapper.Success[IntrospectionResult] {
          case IntrospectionResult.Unavailable => StatusMapper.Result(StatusCode.ERROR)
        }
      )(measured(check, introspectionDuration, IntrospectionAnswer) {
        case IntrospectionResult.Active      => "active"
        case IntrospectionResult.Inactive    => "inactive"
        case IntrospectionResult.Unavailable => "unavailable"
      })

    def jwksRetriever(retriever: ResourceRetriever): ResourceRetriever =
      (url: URL) => {
        val startedAt = java.lang.System.nanoTime()
        try {
          val resource = retriever.retrieveResource(url)
          jwks.fetched("success", java.lang.System.nanoTime() - startedAt)
          resource
        } catch {
          case error: Throwable =>
            jwks.fetched("failure", java.lang.System.nanoTime() - startedAt)
            throw error
        }
      }

    def jwksEvent(name: String): Unit = jwks.happened(name)

    val tokenCacheStats: Option[StatsCounter] = Some(stats)

    // Records how long `effect` took, and what came of it on the current span too.
    private def measured[A](
        effect: UIO[A],
        duration: Histogram[Double],
        key: AttributeKey[String]
    )(code: A => String): UIO[A] =
      effect.timed.flatMap { (elapsed, result) =>
        val outcome = code(result)
        duration.record(
          elapsed.toNanos.toDouble / TimeUnit.SECONDS.toNanos(1L),
          Attributes.of(key, outcome)
        ) *> tracing.setAttribute(key, outcome).as(result)
      }

  }

  private def cacheEventName(event: Event[?, ?]): String = event match {
    case _: CachingJWKSetSource.RefreshInitiatedEvent[?]  => "refresh_initiated"
    case _: CachingJWKSetSource.RefreshCompletedEvent[?]  => "refresh_completed"
    case _: CachingJWKSetSource.RefreshTimedOutEvent[?]   => "refresh_timed_out"
    case _: CachingJWKSetSource.WaitingForRefreshEvent[?] => "waiting_for_refresh"
    case _: CachingJWKSetSource.UnableToRefreshEvent[?]   => "unable_to_refresh"
    case _                                                => "unknown"
  }

}
