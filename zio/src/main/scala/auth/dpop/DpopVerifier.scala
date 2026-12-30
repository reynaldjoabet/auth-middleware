package auth
package dpop

import zio.{IO, Task, UIO, ZIO}
import zio.http.Request

/**
  * Verifies the DPoP proof (RFC 9449) sent with a DPoP-bound access token. The rules are
  * [[DpopProofs]], shared with the http4s service; this adds the effects around them:
  *
  *   1. with `dpopNonceValidator` set, a proof without a valid nonce of ours is answered with a
  *      `use_dpop_nonce` challenge
  *   1. the proof is verified against the request, the token and the key the token is bound to
  *   1. its `jti` is marked used in `dpopJtiStore`, so that it can't be used again
  *
  * A store that can't answer fails the request closed with `503`.
  *
  * @param nonces
  *   without nonces, a proof an attacker keeps from reaching this service can be replayed later;
  *   see [[SenderConstraintPolicy]]
  */
final class DpopVerifier(
    proofs: DpopProofs,
    dpopJtiStore: DpopJtiStore,
    val nonces: Option[DpopNonceValidator],
    events: AuthEvents
) {

  val advertisedAlgorithms: String = proofs.advertisedAlgorithms

  def verifyBinding(
      request: Request,
      accessToken: String,
      boundTo: JwkThumbprint
  ): IO[AuthError, Unit] =
    for {
      proof <- decided(parse(request))
      nonce <- ZIO.foreach(nonces)(acceptedNonce(_, proof))
      key   <- decided(
               proofs.verify(
                 proof,
                 request.method.name,
                 request.url.scheme.map(_.encode),
                 request.url.hostPort.orElse(request.headers.rawHeaders("Host").headOption),
                 request.url.path.encode,
                 accessToken,
                 boundTo,
                 nonce
               )
             )
      first <- dpopJtiStore
                 .markUsed(key, proofs.retention)
                 .catchAll(failure => unavailable("DPoP jti store", failure))
      _ <- refuse(
             AuthError.InvalidDpopProof.Rejected,
             "DPoP proof jti already used: replay detected"
           ).unless(first)
    } yield ()

  /**
    * The `DPoP-Nonce` to send with the answer to `request` (RFC 9449 §8.2). `None` when nonces are
    * not enforced, or when the client should keep the one it has: see
    * [[DpopNonceValidator.nextNonce]].
    */
  def nextNonce(request: Request): Task[Option[DpopNonce]] =
    ZIO
      .foreach(nonces)(dpopNonceValidator =>
        ZIO
          .attempt(parse(request).toOption.flatMap(_.nonce))
          .flatMap(dpopNonceValidator.nextNonce)
      )
      .map(_.flatten)

  private def parse(request: Request): Either[(AuthError, String), DpopProof] =
    proofs.parse(request.headers.rawHeaders("DPoP").toList)

  private def acceptedNonce(
      dpopNonceValidator: DpopNonceValidator,
      proof: DpopProof
  ): IO[AuthError, String] =
    dpopNonceValidator
      .validateNonce(proof.nonce)
      .catchAll(failure => unavailable("DPoP nonce store", failure))
      .flatMap(nonceValidationResult =>
        proofs.nonceOutcome(proof.nonce, nonceValidationResult) match {
          case Right(nonce) => ZIO.succeed(nonce)
          case Left(detail) =>
            dpopNonceValidator.createNonce
              .catchAll(failure => unavailable("DPoP nonce store", failure))
              .flatMap { fresh =>
                // A challenge is a normal part of the protocol, not a failure.
                val authError = AuthError.UseDpopNonce(fresh)
                events.challengeIssued(authError, detail) *> ZIO.fail(authError)
              }
        }
      )

  // The proof carries its own key, so checking it is CPU work only. Anything
  // it throws is a bug, and stays a defect.
  private def decided[A](step: => Either[(AuthError, String), A]): IO[AuthError, A] =
    ZIO.suspendSucceed(step.fold(refuse(_, _), ZIO.succeed(_)))

  private def unavailable(store: String, error: Throwable): IO[AuthError, Nothing] =
    refuse(AuthError.ValidationUnavailable, s"$store unavailable: ${error.getMessage}")

  private def refuse(authError: AuthError, detail: String): IO[AuthError, Nothing] =
    events.authFailed(authError, detail) *> ZIO.fail(authError)

}

object DpopVerifier {

  def make(
      dpopConfig: DpopConfig,
      dpopJtiStore: DpopJtiStore,
      dpopNonceValidator: Option[DpopNonceValidator],
      authEvents: AuthEvents
  ): UIO[DpopVerifier] =
    ZIO.succeed(
      new DpopVerifier(new DpopProofs(dpopConfig), dpopJtiStore, dpopNonceValidator, authEvents)
    )

}
