package app.http

import java.nio.charset.StandardCharsets

import zio.*
import zio.http.*
import zio.http.netty.NettyConfig

/**
  * The HTTP client for calls to other systems. Every call has a time limit and a limit on the size
  * of the answer, and the server's certificate is checked. Redirects are not followed.
  */
final class CommonHttpClient(client: Client, timeout: Duration, maxResponseBytes: Int) {

  import CommonHttpClient.*

  /**
    * The whole answer. Check [[Answer.status]] before reading the body.
    */
  def send(request: Request): IO[Failure, Answer] =
    ZIO
      .scoped(
        client(request).flatMap { response =>
          response.body.asStream
            // One byte more than allowed tells a full body from one that is too long.
            .take(maxResponseBytes.toLong + 1L)
            .runCollect
            .map(bytes => (response.status, bytes))
        }
      )
      .mapError(Failure.NoAnswer(_))
      .filterOrFail((_, bytes) => bytes.size <= maxResponseBytes)(Failure.TooLarge)
      .map((status, bytes) => Answer(status, String(bytes.toArray, StandardCharsets.UTF_8)))
      // Closing the connection must not hold up the time limit.
      .disconnect
      .timeoutFail(Failure.TimedOut)(timeout)

}

object CommonHttpClient {

  final case class Answer(status: Status, body: String)

  enum Failure derives CanEqual {

    case NoAnswer(cause: Throwable)
    case TimedOut
    case TooLarge

  }

  /**
    * A zio-http client that checks certificates against the system's trusted authorities.
    * `Client.default` accepts any certificate.
    */
  val verifyingClient: TaskLayer[Client] =
    (ZLayer.succeed(
      ZClient.Config.default
        .ssl(ClientSSLConfig.FromSystemTrustStore)
        .copy(connectionPool = ConnectionPoolConfig.Dynamic(1, 64, 30.seconds))
    ) ++ ZLayer.succeed(NettyConfig.defaultWithFastShutdown) ++ DnsResolver.default) >>> Client.live

}
