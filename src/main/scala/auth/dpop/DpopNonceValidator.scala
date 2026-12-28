package auth
package dpop

import scala.concurrent.duration.*

import cats.effect.Sync
import cats.syntax.all.*
import cats.Applicative

import javax.crypto.SecretKey

/**
  * Issues and validates resource-server-provided DPoP nonces (RFC 9449 §8-9) — the counterpart of
  * Duende's `IDPoPNonceValidator` (`CreateNonce` / `ValidateNonce`).
  *
  * When a [[DpopVerifier]] is given one of these, it refuses a proof that does not carry a fresh,
  * server-minted `nonce` claim: the client is told to retry with a `DPoP-Nonce` the RS just issued.
  * This is the fix the FAPI 2.0 formal analysis mandates for the DPoP Proof Replay attack — without
  * it a leaked (or blocked-and-substituted) resource request can be replayed, because per-node jti
  * single-use detection never sees the honest request. See [[SenderConstraintPolicy]] for why mTLS
  * binding is not vulnerable here.
  *
  * Two families of implementation with different strength/operability trades:
  *   - [[DpopNonceValidator.stateless]] — encrypted-timestamp freshness proof, multi-node with a
  *     shared key and no store (Duende's `DefaultDPoPNonceValidator` design)
  *   - [[DpopNonceValidator.fromStore]] over a [[DpopNonceStore]] — strictly single-use nonces
  *     backed by real state (in-memory per node, or Redis for cross-node single-use)
  */
trait DpopNonceValidator[F[_]] {

  /**
    * Mint a fresh nonce to hand to the client in a `DPoP-Nonce` header. (Duende: `CreateNonce`.)
    */
  def createNonce: F[DpopNonce]

  /**
    * Check the `nonce` claim a proof presented, if any. (Duende: `ValidateNonce`.)
    */
  def validateNonce(presented: Option[String]): F[NonceValidationResult]

  /**
    * The nonce to send with the answer to a request that presented `presented`, or `None` when the
    * client should keep using that one. Consumes nothing.
    */
  def nextNonce(presented: Option[String]): F[Option[DpopNonce]]

}

object DpopNonceValidator {

  /**
    * Adapt a [[DpopNonceStore]] (in-memory, Redis, …) into a validator with strictly single-use
    * semantics: [[NonceValidationResult.Valid]] consumes the nonce, so a second presentation is
    * [[NonceValidationResult.Invalid]].
    */
  def fromStore[F[_]: Applicative](
      dpopNonceStore: DpopNonceStore[F]
  ): DpopNonceValidator[F] =
    new DpopNonceValidator[F] {
      def createNonce: F[DpopNonce] = dpopNonceStore.createNonce

      def validateNonce(presented: Option[String]): F[NonceValidationResult] =
        presented match {
          case None        => NonceValidationResult.Missing.pure[F]
          case Some(value) =>
            dpopNonceStore.consume(value).map {
              case true  => NonceValidationResult.Valid
              case false => NonceValidationResult.Invalid
            }
        }

      // The presented nonce is used up, so the client always needs another.
      def nextNonce(presented: Option[String]): F[Option[DpopNonce]] =
        dpopNonceStore.createNonce.map(Some(_))
    }

  /**
    * Single-node, single-use validator over [[DpopNonceStore.inMemory]] — see that adapter for the
    * semantics and sizing guidance.
    */
  def inMemory[F[_]: Sync](
      ttl: FiniteDuration = 5.minutes,
      maxEntries: Long = 100_000L
  ): F[DpopNonceValidator[F]] =
    DpopNonceStore.inMemory[F](ttl, maxEntries).map(fromStore[F])

  /**
    * Stateless, multi-node validator — the pattern of Duende IdentityServer's
    * `DefaultDPoPNonceValidator`: the nonce *is* an AES-GCM-encrypted server timestamp, so
    * validation is decrypt + freshness check. No nonce store, no Redis: any node holding the same
    * key can validate a nonce any other node issued, and restarts lose nothing.
    *
    * Trade-off vs a [[fromStore]] validator (single-use): a stateless nonce is a freshness proof,
    * not a one-time value — it stays acceptable until `lifetime` elapses. Replay of a whole *proof*
    * is still caught by the verifier's jti single-use checker (per node), so what the nonce bounds
    * is the cross-node replay window: an attacker who captured a proof and plays it against a
    * *different* node has at most `lifetime` to do so. Duende accepts exactly this trade (nonce
    * validity = proof lifetime + skew); keep `lifetime` as tight as your clients' round trips
    * allow. [[AccessTokenAuth]] sends a new `DPoP-Nonce` once the presented one has reached half
    * its lifetime ([[StatelessNonces.next]]). A client that calls at least once in every half
    * lifetime therefore always holds an acceptable one; one that idles longer may pay a
    * `use_dpop_nonce` round trip.
    *
    * Key rotation is first-class, mirroring ASP.NET DataProtection's key ring (which Duende gets
    * for free): mint with `key`, accept with `key` or any of `previousKeys`. Roll a key by moving
    * it to `previousKeys` and deploying a fresh `key`; in-flight nonces stay valid, and the old key
    * can be dropped one nonce-`lifetime` later.
    *
    * @param key
    *   AES key (128/192/256-bit) shared by every node — distribute via your secret manager, rotate
    *   like any other service credential. Use [[randomKey]] only for single-node or test
    *   deployments.
    * @param previousKeys
    *   retired minting keys still accepted for validation during rotation
    * @param lifetime
    *   how long an issued nonce stays acceptable
    * @param forwardSkew
    *   tolerated clock drift for a nonce that appears to come from the future — the issuing clock
    *   is another *server* node, so keep this small (Duende's `ProofTokenNonceClockSkew` is 5
    *   seconds, vs 25 for client-minted `iat`)
    */
  def stateless[F[_]: Sync](
      key: SecretKey,
      previousKeys: List[SecretKey] = Nil,
      lifetime: FiniteDuration = 5.minutes,
      forwardSkew: FiniteDuration = 5.seconds
  ): F[DpopNonceValidator[F]] =
    Sync[F].delay {
      val statelessNonces = new StatelessNonces(key, previousKeys, lifetime, forwardSkew)

      new DpopNonceValidator[F] {
        def createNonce: F[DpopNonce] =
          Sync[F].realTimeInstant.flatMap(now => Sync[F].delay(statelessNonces.create(now)))

        def validateNonce(presented: Option[String]): F[NonceValidationResult] =
          Sync[F].realTimeInstant.flatMap(now =>
            Sync[F].delay(statelessNonces.check(presented, now))
          )

        def nextNonce(presented: Option[String]): F[Option[DpopNonce]] =
          Sync[F].realTimeInstant.flatMap(now =>
            Sync[F].delay(statelessNonces.next(presented, now))
          )
      }
    }

  /**
    * A fresh 256-bit AES key for [[stateless]]. Single-node/test convenience: nonces die with the
    * process and no other node can validate them — in production load a shared key
    * ([[keyFromBytes]]) from your secret manager.
    */
  def randomKey[F[_]: Sync]: F[SecretKey] = Sync[F].delay(StatelessNonces.randomKey())

  /**
    * Wrap key material from a secret manager (16, 24 or 32 bytes).
    */
  def keyFromBytes(bytes: Array[Byte]): SecretKey = DpopKeys.nonceKeyFromBytes(bytes)

}
