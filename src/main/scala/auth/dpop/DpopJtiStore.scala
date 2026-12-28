package auth
package dpop

import scala.concurrent.duration.FiniteDuration

import cats.effect.Sync

/**
  * Single-use set for DPoP proof `jti`s (RFC 9449 §11.1) — the replay anchor.
  *
  * This replaces handing Nimbus a synchronous `SingleUseChecker`. Nimbus calls that interface from
  * inside proof verification, so a shared-store checker had to block a thread on the network round
  * trip; at high request rates that is a thread parked per in-flight DPoP request, and a stalled
  * store grows the blocking pool without bound. Here the check is an ordinary effect, run after
  * Nimbus has verified the proof, so a store round trip suspends a fiber instead of pinning a
  * thread.
  *
  * Order matters: the jti is spent only once the proof is otherwise valid, so a forged proof cannot
  * burn a legitimate client's jti.
  */
trait DpopJtiStore[F[_]] {

  /**
    * Atomically record `key` as spent for at least `retention`.
    *
    * @return
    *   `true` if this call spent it, `false` if it was already spent (a replay). A store failure is
    *   raised; the verifier fails closed on it.
    */
  def markUsed(key: String, retention: FiniteDuration): F[Boolean]
}

object DpopJtiStore {

  /**
    * Per-node, in-memory store ([[SpentJtis]]) — correct for a single node only. Behind a load
    * balancer use a shared store (see `app.infra.redis.RedisDpopJtiStore`), or a replay sent to a
    * different node is accepted.
    */
  def inMemory[F[_]: Sync]: F[DpopJtiStore[F]] =
    Sync[F].delay {
      val spentJtis = new SpentJtis
      (key, retention) => Sync[F].delay(spentJtis.markUsed(key, retention))
    }

}
