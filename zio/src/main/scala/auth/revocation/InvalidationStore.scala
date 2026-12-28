package auth
package revocation

import java.time.Instant

import scala.concurrent.duration.FiniteDuration

import zio.{Clock, Task, UIO, ZIO}

/**
  * The shared [[InvalidationCopy]] as a [[TokenDenylist]] with [[SubjectRevocations]]: revocation
  * checks answered from this node's memory. It fails instead of answering while its copy may be
  * incomplete. Filled by `app.infra.kafka.KafkaInvalidations`.
  */
final class InvalidationStore(copy: InvalidationCopy) extends TokenDenylist {

  def record(invalidation: TokenInvalidation): UIO[Unit] = ZIO.succeed(copy.record(invalidation))

  /**
    * Records that every invalidation published up to `asOf` has been applied.
    */
  def markFresh(asOf: Instant): UIO[Unit] = ZIO.succeed(copy.markFresh(asOf))

  /**
    * Caught up once, and confirmed current since: what `/ready` reports.
    */
  val isReady: UIO[Boolean] = Clock.instant.map(copy.isReady)

  def isRevoked(tokenId: String): Task[Boolean] =
    Clock.instant.flatMap(now => ZIO.fromEither(copy.isRevoked(tokenId, now)))

  override val subjects: Option[SubjectRevocations] =
    Some(subject => Clock.instant.flatMap(now => ZIO.fromEither(copy.revokedBefore(subject, now))))

}

object InvalidationStore {

  def make(maxTokenLifetime: FiniteDuration, maxStaleness: FiniteDuration): UIO[InvalidationStore] =
    ZIO.succeed(new InvalidationStore(new InvalidationCopy(maxTokenLifetime, maxStaleness)))

}
