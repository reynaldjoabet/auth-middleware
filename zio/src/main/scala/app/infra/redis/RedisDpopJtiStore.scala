package app.infra.redis

import java.util.concurrent.TimeoutException

import scala.concurrent.duration.FiniteDuration

import auth.dpop.DpopJtiStore
import sage.backend.SageClient
import sage.commands.{Commands, SetCondition, SetExpiry}
import zio.{Duration, Task}

/**
  * The proofs used on any node, in Redis: one atomic `SET key 1 NX EX`. Same keys as the http4s
  * service's store, so a proof used at one service is refused at the other.
  *
  * @param timeout
  *   bound on one command; past it the request fails closed
  * @param margin
  *   kept on top of the retention: Redis's clock ends an entry, this node's clock ends the proof
  */
final class RedisDpopJtiStore(
    client: SageClient,
    timeout: FiniteDuration,
    prefix: String = "dpop:jti:",
    margin: FiniteDuration = FiniteDuration(30, "seconds")
) extends DpopJtiStore {

  def markUsed(key: String, retention: FiniteDuration): Task[Boolean] =
    client
      .run(
        Commands.set(
          prefix + key,
          "1",
          SetExpiry.In(retention + margin),
          SetCondition.IfNotExists
        )
      )
      .timeoutFail(new TimeoutException(s"DPoP proof check exceeded $timeout"))(
        Duration.fromScala(timeout)
      )

}
