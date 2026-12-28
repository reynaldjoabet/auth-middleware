package auth
package dpop

import scala.concurrent.duration.FiniteDuration

import zio.{Task, UIO, ZIO}

/**
  * Single-use set for DPoP proof `jti`s (RFC 9449 §11.1), which stops a proof from being used
  * twice. The ZIO counterpart of the http4s service's trait of the same name, with the same keys.
  */
trait DpopJtiStore {

  /**
    * Atomically records `key` as spent for at least `retention`: `true` if this call spent it,
    * `false` if it was already spent (a replay). A failure means "cannot tell", and the verifier
    * fails closed with `503`.
    */
  def markUsed(key: String, retention: FiniteDuration): Task[Boolean]

}

object DpopJtiStore {

  /**
    * One node's own set ([[SpentJtis]]); a replay sent to another node isn't seen.
    */
  val inMemory: UIO[DpopJtiStore] =
    ZIO.succeed {
      val spentJtis = new SpentJtis
      (key, retention) => ZIO.succeed(spentJtis.markUsed(key, retention))
    }

}
