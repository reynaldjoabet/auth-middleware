package app.infra.redis

import java.util.concurrent.TimeoutException

import scala.concurrent.duration.FiniteDuration

import auth.dpop.DpopNonceStore
import auth.DpopNonce
import com.nimbusds.openid.connect.sdk.Nonce
import sage.backend.SageClient
import sage.commands.{Commands, SetExpiry}
import zio.{Duration, Task, ZIO}

/**
  * Single-use nonces in Redis: `SET key 1 EX ttl` to make one, and `DEL`, whose count says whether
  * it was still there, to use it. Same keys as the http4s service's store.
  *
  * @param timeout
  *   bound on one command; past it the request fails closed
  * @param ttl
  *   how long an unused nonce lasts
  */
final class RedisDpopNonceStore(
    client: SageClient,
    timeout: FiniteDuration,
    ttl: FiniteDuration,
    prefix: String = "dpop:nonce:"
) extends DpopNonceStore {

  // Nimbus's Nonce is 256 bits of SecureRandom, base64url.
  def createNonce: Task[DpopNonce] =
    ZIO
      .succeed(new Nonce().getValue)
      .flatMap(value =>
        bounded(client.run(Commands.set(prefix + value, "1", SetExpiry.In(ttl))))
          .as(DpopNonce.assume(value))
      )

  def consume(presented: String): Task[Boolean] =
    bounded(client.run(Commands.del(prefix + presented))).map(_ > 0L)

  private def bounded[A](command: Task[A]): Task[A] =
    command.timeoutFail(new TimeoutException(s"DPoP nonce command exceeded $timeout"))(
      Duration.fromScala(timeout)
    )

}
