package auth
package dpop

import cats.effect.{Resource, Sync}
import cats.syntax.all.*

import com.nimbusds.jose.JWSAlgorithm
import org.http4s.headers.Host
import org.http4s.Request
import org.typelevel.ci.*

/**
  * Verifies DPoP proofs (RFC 9449) presented alongside DPoP-bound access tokens.
  *
  * This verifier is distinct from [[AccessTokenValidator]], which validates access tokens. Although
  * both work with JWTs, they have incompatible claims and lifecycles:
  *   - Access tokens are long-lived (hours) and issued by the authorization server
  *   - DPoP proofs are short-lived (seconds) and issued per-request by the client
  *
  * See `docs/VALIDATOR_ARCHITECTURE.md` for the full architecture.
  */
trait DpopVerifier[F[_]] {

  /**
    * Algorithms accepted for proofs — advertised in `WWW-Authenticate: DPoP algs="…"`.
    */
  def algorithms: Set[JWSAlgorithm]

  /**
    * The DPoP nonce validator when RFC 9449 §8-9 server-provided nonces are enforced.
    */
  def dpopNonceValidator: Option[DpopNonceValidator[F]]

  /**
    * The `DPoP-Nonce` to send with the answer to `req` (RFC 9449 §8.2), so that an active client
    * needs no challenge round trip after the first. `None` when nonces are not enforced, or when
    * the client should keep the one it has: see [[DpopNonceValidator.nextNonce]].
    */
  def nextNonce(req: Request[F]): F[Option[DpopNonce]]

  /**
    * Verify that the DPoP proof is bound correctly to this request and the access token.
    *
    * The rules are [[DpopProofs]], shared with the ZIO service; this adds the effects, the nonce
    * check and the single-use `jti` store:
    *   - Key binding (proof's JWK thumbprint matches token's `cnf.jkt`)
    *   - Request binding (proof's `htm`/`htu` match this request's method/URI)
    *   - Proof freshness (proof's `iat` is recent)
    *   - Replay prevention (proof's `jti` is single-use)
    *   - Optional nonce validation (RFC 9449 §8-9 FAPI 2.0 fix)
    *
    * @param req
    *   the HTTP request carrying the DPoP header
    * @param accessToken
    *   the access token string (to compute `ath` hash for comparison)
    * @param cnfKeyThumbprint
    *   the JWK thumbprint from the access token's `cnf.jkt` claim; the proof's key must hash to
    *   exactly this value
    * @return
    *   Right(()) if proof is validly bound to this request and token; Left(AuthError) if binding
    *   fails, with diagnostics reported via AuthEvents
    */
  def verifyBinding(
      req: Request[F],
      accessToken: String,
      cnfKeyThumbprint: JwkThumbprint
  ): F[Either[AuthError, Unit]]

}

object DpopVerifier {

  private val DpopHeader = ci"DPoP"

  /**
    * `ath` claim value for an access token: base64url(SHA-256(token)).
    */
  def accessTokenHash(accessToken: String): String = DpopKeys.accessTokenHash(accessToken)

  /**
    * Production verifier over [[DpopProofs]].
    *
    * Replay protection has two layers:
    *   - jti single-use via a [[DpopJtiStore]], checked as an effect *after* the proof has
    *     verified. Defaults to a per-node in-memory store. Behind a load balancer pass a shared
    *     store (e.g. Redis) so a replayed proof is caught whichever node it lands on. A store
    *     failure fails closed as `503`.
    *   - `dpopNonceValidator`: when supplied, RS-provided nonces (RFC 9449 §8-9) are *required* on
    *     every proof. This is the FAPI 2.0 fix for DPoP Proof Replay — jti single-use alone cannot
    *     stop a network attacker who blocks the honest request, since the RS never sees the
    *     original. Leave it `None` only where mTLS binding or a lower risk tier applies.
    *
    * Acquire the verifier once at startup and reuse it across requests.
    *
    * @param jtiStore
    *   the DPoP proof `jti` single-use store. `None` (default) creates a per-node in-memory one;
    *   `Some` injects a shared store for multi-node deployments.
    */
  def default[F[_]: Sync](
      dpopConfig: DpopConfig,
      events: AuthEvents[F],
      dpopNonceValidator: Option[DpopNonceValidator[F]] = None,
      jtiStore: Option[DpopJtiStore[F]] = None
  ): Resource[F, DpopVerifier[F]] =
    Resource.eval(
      (
        Sync[F].delay(new DpopProofs(dpopConfig)),
        jtiStore.fold(DpopJtiStore.inMemory[F])(Sync[F].pure)
      ).mapN(new LiveDpopVerifier[F](_, _, dpopNonceValidator, events))
    )

  private final class LiveDpopVerifier[F[_]: Sync](
      proofs: DpopProofs,
      store: DpopJtiStore[F],
      val dpopNonceValidator: Option[DpopNonceValidator[F]],
      events: AuthEvents[F]
  ) extends DpopVerifier[F] {

    val algorithms: Set[JWSAlgorithm] = proofs.algorithms

    def nextNonce(req: Request[F]): F[Option[DpopNonce]] =
      dpopNonceValidator.flatTraverse(dpopNonceValidator =>
        parse(req).flatMap(proof => dpopNonceValidator.nextNonce(proof.toOption.flatMap(_.nonce)))
      )

    private def parse(req: Request[F]): F[Either[(AuthError, String), DpopProof]] =
      Sync[F].delay(proofs.parse(req.headers.get(DpopHeader).fold(Nil)(_.toList.map(_.value))))

    def verifyBinding(
        req: Request[F],
        accessToken: String,
        cnfKeyThumbprint: JwkThumbprint
    ): F[Either[AuthError, Unit]] =
      parse(req).flatMap {
        case Left((error, detail)) => fail(error, detail)
        case Right(proof)          =>
          dpopNonceValidator match {
            case None                     => verifyAndMarkUsed(req, accessToken, cnfKeyThumbprint, proof, None)
            case Some(dpopNonceValidator) =>
              // A nonce store we cannot reach proves nothing: fail closed
              // with 503, as for every other auth dependency.
              dpopNonceValidator.validateNonce(proof.nonce).attempt.flatMap {
                case Left(failure)                => nonceStoreUnavailable(failure)
                case Right(nonceValidationResult) =>
                  proofs.nonceOutcome(proof.nonce, nonceValidationResult) match {
                    case Left(detail) => challenge(dpopNonceValidator, detail)
                    case Right(nonce) =>
                      verifyAndMarkUsed(req, accessToken, cnfKeyThumbprint, proof, Some(nonce))
                  }
              }
          }
      }

    // `delay`, not `blocking`: the proof carries its own key, so this is CPU work
    // only. The jti is spent after it (RFC 9449 §11.1); a proof we cannot prove
    // unused is not accepted.
    private def verifyAndMarkUsed(
        req: Request[F],
        accessToken: String,
        cnfKeyThumbprint: JwkThumbprint,
        proof: DpopProof,
        nonce: Option[String]
    ): F[Either[AuthError, Unit]] =
      Sync[F]
        .delay(
          proofs.verify(
            proof,
            req.method.name,
            req.uri.scheme.map(_.value),
            authorityOf(req),
            req.uri.path.renderString,
            accessToken,
            cnfKeyThumbprint,
            nonce
          )
        )
        .flatMap {
          case Left((error, detail)) => fail(error, detail)
          case Right(key)            =>
            store.markUsed(key, proofs.retention).attempt.flatMap {
              case Right(true)  => ().asRight[AuthError].pure[F]
              case Right(false) =>
                fail(
                  AuthError.InvalidDpopProof.Rejected,
                  "DPoP proof jti already used: replay detected"
                )
              case Left(failure) =>
                fail(
                  AuthError.ValidationUnavailable,
                  s"DPoP jti store unavailable: ${failure.getMessage}"
                )
            }
        }

    private def authorityOf(req: Request[F]): Option[String] =
      req.uri.authority
        .map(_.renderString)
        .orElse(
          req.headers
            .get[Host]
            .map(hostHeader => hostHeader.host + hostHeader.port.fold("")(port => ":" + port))
        )

    // Reported via `challengeIssued`, not `authFailed` — a challenge is routine
    // protocol flow, not a denial.
    private def challenge(
        dpopNonceValidator: DpopNonceValidator[F],
        detail: String
    ): F[Either[AuthError, Unit]] =
      dpopNonceValidator.createNonce.attempt.flatMap {
        case Right(nonce) =>
          val err = AuthError.UseDpopNonce(nonce)
          events.challengeIssued(err, detail).as(err.asLeft)
        case Left(failure) => nonceStoreUnavailable(failure)
      }

    private def nonceStoreUnavailable(error: Throwable): F[Either[AuthError, Unit]] =
      fail(AuthError.ValidationUnavailable, s"DPoP nonce store unavailable: ${error.getMessage}")

    private def fail(authError: AuthError, detail: String): F[Either[AuthError, Unit]] =
      events.authFailed(authError, detail).as(authError.asLeft)

  }

}
