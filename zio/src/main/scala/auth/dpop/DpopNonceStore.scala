package auth
package dpop

import zio.Task

/**
  * Storage for strictly single-use DPoP nonces; see [[DpopNonceValidator.fromStore]].
  */
trait DpopNonceStore {

  /**
    * Creates and records a fresh nonce.
    */
  def createNonce: Task[DpopNonce]

  /**
    * Atomically uses up a presented nonce: `true` only for the first use of a value this store
    * minted and that has not expired.
    */
  def consume(presented: String): Task[Boolean]

}
