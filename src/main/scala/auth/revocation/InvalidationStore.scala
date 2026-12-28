package auth
package revocation

import java.time.Instant

import scala.concurrent.duration.*

import cats.effect.Sync
import cats.syntax.all.*

/**
  * The shared [[InvalidationCopy]] as a [[TokenDenylist]] with [[SubjectRevocations]]: every node's
  * own copy of the invalidations its token service published, answered from memory. It is filled
  * from an event stream (see `app.infra.kafka.KafkaInvalidations`), so a lookup never leaves the
  * process.
  *
  * While the copy may be incomplete it raises [[InvalidationCopy.NotCurrent]] instead of answering,
  * which the validator turns into a fail-closed `503`.
  */
final class InvalidationStore[F[_]] private (copy: InvalidationCopy)(using F: Sync[F])
    extends TokenDenylist[F] {

  // --- writes: the feed -----------------------------------------------------

  def record(invalidation: TokenInvalidation): F[Unit] = F.delay(copy.record(invalidation))

  /**
    * Records that every invalidation published up to `asOf` has been applied.
    */
  def markFresh(asOf: Instant): F[Unit] = F.delay(copy.markFresh(asOf))

  // --- reads: the validator -------------------------------------------------

  /**
    * Caught up once, and confirmed current within `maxStaleness`: what `/ready` reports.
    */
  def isReady: F[Boolean] = F.delay(copy.isReady(Instant.now()))

  def isRevoked(tokenId: String): F[Boolean] =
    F.delay(copy.isRevoked(tokenId, Instant.now())).flatMap(_.liftTo[F])

  override val subjects: Option[SubjectRevocations[F]] =
    Some(subject => F.delay(copy.revokedBefore(subject, Instant.now())).flatMap(_.liftTo[F]))

}

object InvalidationStore {

  /**
    * See [[InvalidationCopy]] for the parameters.
    */
  def apply[F[_]: Sync](
      maxTokenLifetime: FiniteDuration,
      maxStaleness: FiniteDuration,
      retentionMargin: FiniteDuration = 5.minutes
  ): F[InvalidationStore[F]] =
    Sync[F].delay(
      new InvalidationStore[F](
        new InvalidationCopy(maxTokenLifetime, maxStaleness, retentionMargin)
      )
    )

}
