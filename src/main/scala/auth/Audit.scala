package auth

import java.time.Instant

import cats.effect.{Ref, Sync}
import cats.syntax.all.*

import io.github.iltotore.iron.*

/**
  * An immutable audit record for one authentication decision. Carries only redaction-safe
  * identifiers (subject / client / token id), never token material or claim values.
  */
final case class AuditRecord(
    at: Instant,
    decision: String,
    subject: Option[String],
    clientId: Option[String],
    tokenId: Option[String]
)

/**
  * Append-only sink for audit records. Back it with durable, tamper-evident storage (WORM bucket,
  * append-only table, SIEM) for compliance.
  */
trait Audit[F[_]] {
  def record(auditRecord: AuditRecord): F[Unit]
}

object Audit {

  /**
    * In-memory sink, for tests and local development. Returns the sink plus a reader that yields
    * the records in insertion order.
    */
  def inMemory[F[_]: Sync]: F[(Audit[F], F[List[AuditRecord]])] =
    Ref.of[F, List[AuditRecord]](Nil).map { ref =>
      val sink = new Audit[F] {
        def record(auditRecord: AuditRecord): F[Unit] = ref.update(auditRecord :: _)
      }
      (sink, ref.get.map(_.reverse))
    }

}

/**
  * Adapts an [[Audit]] sink to the [[AuthEvents]] seam: every granted or denied decision is written
  * to the audit trail, then forwarded to `underlyingAuthEvents`.
  */
object AuditAuthEvents {

  def apply[F[_]: Sync](
      audit: Audit[F],
      underlyingAuthEvents: AuthEvents[F]
  ): AuthEvents[F] =
    new AuthEvents[F] {

      def authSucceeded(context: AuthContext): F[Unit] =
        Sync[F].realTimeInstant.flatMap { now =>
          audit.record(
            AuditRecord(
              at = now,
              decision = "granted",
              subject = Some(context.subject.value: String),
              clientId = context.clientId.map(clientId => clientId.value: String),
              tokenId = context.tokenId.map(tokenId => tokenId.value: String)
            )
          )
        } *> underlyingAuthEvents.authSucceeded(context)

      def authFailed(authError: AuthError, internalDetail: String): F[Unit] =
        Sync[F].realTimeInstant.flatMap { now =>
          audit.record(
            AuditRecord(
              at = now,
              decision = s"denied:${outcomeCode(authError)}",
              subject = None,
              clientId = None,
              tokenId = None
            )
          )
        } *> underlyingAuthEvents.authFailed(authError, internalDetail)

      // A challenge (e.g. use_dpop_nonce) is routine protocol flow, not a
      // denial — record it under its own decision prefix so failure metrics
      // and compliance reviews are not polluted with non-failures.
      override def challengeIssued(
          authError: AuthError,
          internalDetail: String
      ): F[Unit] =
        Sync[F].realTimeInstant.flatMap { now =>
          audit.record(
            AuditRecord(
              at = now,
              decision = s"challenged:${outcomeCode(authError)}",
              subject = None,
              clientId = None,
              tokenId = None
            )
          )
        } *> underlyingAuthEvents.challengeIssued(authError, internalDetail)
    }

}
