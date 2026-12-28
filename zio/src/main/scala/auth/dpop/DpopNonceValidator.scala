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

  /**
    * The nonce to send with the answer to a request that presented `presented`, or `None` when the
    * client should keep using that one. Consumes nothing.
    */
  def nextNonce(presented: Option[String]): Task[Option[DpopNonce]]

}

object DpopNonceValidator {

  /**
    * Encrypted timestamps ([[StatelessNonces]]): no store, usable until they expire. Any node with
    * the key accepts them. A client gets a new one from half the lifetime of the one it has
    * ([[StatelessNonces.next]]).
    */
  def stateless(statelessNonces: StatelessNonces): DpopNonceValidator =
    new DpopNonceValidator {
      def createNonce: Task[DpopNonce] =
        Clock.instant.flatMap(now => ZIO.attempt(statelessNonces.create(now)))
      def validateNonce(presented: Option[String]): Task[NonceValidationResult] =
        Clock.instant.flatMap(now => ZIO.attempt(statelessNonces.check(presented, now)))
      def nextNonce(presented: Option[String]): Task[Option[DpopNonce]] =
        Clock.instant.flatMap(now => ZIO.attempt(statelessNonces.next(presented, now)))
    }

  /**
    * Nonces from a shared store, each accepted once.
    */
  def fromStore(dpopNonceStore: DpopNonceStore): DpopNonceValidator =
    new DpopNonceValidator {
      def createNonce: Task[DpopNonce]                                          = dpopNonceStore.createNonce
      def validateNonce(presented: Option[String]): Task[NonceValidationResult] =
        presented match {
          case None        => ZIO.succeed(NonceValidationResult.Missing)
          case Some(value) =>
            dpopNonceStore
              .consume(value)
              .map(first =>
                if (first) NonceValidationResult.Valid else NonceValidationResult.Invalid
              )
        }
      // The presented nonce is used up, so the client always needs another.
      def nextNonce(presented: Option[String]): Task[Option[DpopNonce]] =
        dpopNonceStore.createNonce.asSome
    }

}
