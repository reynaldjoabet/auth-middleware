package auth
package dpop

import zio.{Clock, Task, ZIO}

/**
  * Issues and checks the nonces this service requires in DPoP proofs (RFC 9449 §8-9). The ZIO
  * counterpart of the http4s service's trait of the same name, which explains the choice between
  * the two kinds.
  */
trait DpopNonceValidator {

  /**
    * A fresh nonce for a `DPoP-Nonce` header.
    */
  def createNonce: Task[DpopNonce]

  /**
    * Checks the `nonce` claim of a proof, if it has one.
    */
  def validateNonce(presented: Option[String]): Task[NonceValidationResult]

}

object DpopNonceValidator {

  /**
    * Encrypted timestamps ([[StatelessNonces]]): no store, usable until they expire. Any node with
    * the key accepts them.
    */
  def stateless(nonces: StatelessNonces): DpopNonceValidator =
    new DpopNonceValidator {
      def createNonce: Task[DpopNonce] =
        Clock.instant.flatMap(now => ZIO.attempt(nonces.create(now)))
      def validateNonce(presented: Option[String]): Task[NonceValidationResult] =
        Clock.instant.flatMap(now => ZIO.attempt(nonces.check(presented, now)))
    }

  /**
    * Nonces from a shared store, each accepted once.
    */
  def fromStore(store: DpopNonceStore): DpopNonceValidator =
    new DpopNonceValidator {
      def createNonce: Task[DpopNonce]                                          = store.mint
      def validateNonce(presented: Option[String]): Task[NonceValidationResult] =
        presented match {
          case None        => ZIO.succeed(NonceValidationResult.Missing)
          case Some(value) =>
            store
              .consume(value)
              .map(first =>
                if (first) NonceValidationResult.Valid else NonceValidationResult.Invalid
              )
        }
    }

}
