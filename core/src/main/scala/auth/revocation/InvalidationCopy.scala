package auth
package revocation

import java.time.{Duration as JDuration, Instant}
import java.util.concurrent.atomic.AtomicReference

import scala.concurrent.duration.*

import com.github.benmanes.caffeine.cache.{Cache, Caffeine, Expiry}

/**
  * A node's own copy of the invalidations its token service published, answered from memory. Each
  * service wraps it in its own effects and fills it from its own Kafka client.
  *
  * A local copy is only as good as its feed, so it refuses to answer when it cannot vouch for
  * itself, and the validator fails the request closed with `503`:
  *
  *   - before the first catch-up: the feed has not yet replayed the invalidations published before
  *     this node started, so a token revoked then would be accepted
  *   - when stale: the feed has not been confirmed current for `maxStaleness` (the consumer is
  *     stuck, or the broker unreachable), so recent revocations may be missing
  *
  * Entries expire on their own: a token entry once the token itself has expired, a subject entry
  * once every token issued before its cut-off has (`maxTokenLifetime` later). Memory is bounded by
  * the invalidations of one token lifetime, not by history. Both lifetimes are padded by
  * `retentionMargin`, so clock skew between the token service and this node cannot expire an entry
  * while its token is still accepted.
  *
  * @param maxTokenLifetime
  *   the longest lifetime (`exp - iat`) the token service issues; how long a subject cut-off stays
  *   relevant
  * @param maxStaleness
  *   how long the feed may go unconfirmed before lookups fail closed
  */
final class InvalidationCopy(
    maxTokenLifetime: FiniteDuration,
    maxStaleness: FiniteDuration,
    retentionMargin: FiniteDuration = 5.minutes
) {

  import InvalidationCopy.{expiringAt, latest, NotCurrent}

  private val tokens: Cache[String, Instant] = expiringAt(retentionMargin)(identity)

  private val subjectCutoffs: Cache[String, Instant] =
    expiringAt(retentionMargin)(_.plusNanos(maxTokenLifetime.toNanos))

  private val freshAsOf = new AtomicReference[Option[Instant]](None)

  // --- writes: the feed -----------------------------------------------------

  /**
    * Applies one invalidation. Idempotent, and order-insensitive for a subject (the latest cut-off
    * wins), so replaying the feed from any point is safe.
    */
  def record(invalidation: TokenInvalidation): Unit =
    invalidation match {
      case TokenInvalidation.Token(jti, expiresAt) =>
        tokens.asMap().merge(jti, expiresAt, latest(_, _)): Unit
      case TokenInvalidation.Subject(subject, before, _) =>
        subjectCutoffs.asMap().merge(subject, before, latest(_, _)): Unit
    }

  /**
    * Records that every invalidation published up to `asOf` has been applied. Never moves back.
    */
  def markFresh(asOf: Instant): Unit =
    freshAsOf.updateAndGet(current => Some(current.fold(asOf)(latest(_, asOf)))): Unit

  // --- reads: the validator -------------------------------------------------

  /**
    * Caught up once, and confirmed current within `maxStaleness`: what `/ready` reports.
    */
  def isReady(now: Instant): Boolean = whenCurrent(now)(()).isRight

  def isRevoked(tokenId: String, now: Instant): Either[NotCurrent, Boolean] =
    whenCurrent(now)(Option(tokens.getIfPresent(tokenId)).isDefined)

  /**
    * The latest cut-off for `subject`, if any; see [[SubjectCutoff]].
    */
  def revokedBefore(subject: String, now: Instant): Either[NotCurrent, Option[Instant]] =
    whenCurrent(now)(Option(subjectCutoffs.getIfPresent(subject)))

  private def whenCurrent[A](now: Instant)(answer: => A): Either[NotCurrent, A] =
    freshAsOf.get() match {
      case None       => Left(NotCurrent("the invalidation feed has not caught up since start"))
      case Some(asOf) =>
        val age = JDuration.between(asOf, now)
        if (age.compareTo(JDuration.ofNanos(maxStaleness.toNanos)) > 0)
          Left(
            NotCurrent(s"the invalidation feed was last confirmed current ${age.toSeconds} s ago")
          )
        else Right(answer)
    }

}

object InvalidationCopy {

  /**
    * Returned instead of an answer; the validator fails the request closed with `503`.
    */
  final case class NotCurrent(reason: String) extends RuntimeException(reason)

  private def latest(firstTimestamp: Instant, secondTimestamp: Instant): Instant =
    if (firstTimestamp.isAfter(secondTimestamp)) firstTimestamp else secondTimestamp

  // Each entry expires at its own instant (+ margin), measured from now.
  private def expiringAt(margin: FiniteDuration)(
      lastsUntil: Instant => Instant
  ): Cache[String, Instant] =
    Caffeine
      .newBuilder()
      .expireAfter(new Expiry[String, Instant] {
        private def remaining(value: Instant): Long =
          JDuration.between(Instant.now(), lastsUntil(value)).toNanos.max(0L) + margin.toNanos
        def expireAfterCreate(key: String, value: Instant, now: Long): Long                = remaining(value)
        def expireAfterUpdate(key: String, value: Instant, now: Long, current: Long): Long =
          remaining(value)
        def expireAfterRead(key: String, value: Instant, now: Long, current: Long): Long =
          current
      })
      .build[String, Instant]()

}
