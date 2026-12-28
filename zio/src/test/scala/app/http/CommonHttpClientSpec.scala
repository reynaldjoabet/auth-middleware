package app.http

import java.net.{InetAddress, InetSocketAddress}
import java.security.{KeyPairGenerator, KeyStore}
import java.time.Instant
import java.util.concurrent.atomic.AtomicInteger
import java.util.Date

import com.nimbusds.oauth2.sdk.id.Issuer
import com.nimbusds.oauth2.sdk.util.X509CertificateUtils
import com.sun.net.httpserver.{HttpsConfigurator, HttpsServer}
import javax.net.ssl.{KeyManagerFactory, SSLContext}
import zio.{durationInt, Promise, Scope, ZIO}
import zio.http.{handler, Client, Method, Request, Response, Routes, Status, URL}
import zio.test.*
import CommonHttpClient.Failure

object CommonHttpClientSpec extends ZIOSpecDefault {

  /**
    * An HTTPS server whose certificate no authority signed. It counts the requests it gets.
    */
  private def selfSignedServer(requests: AtomicInteger): ZIO[Scope, Throwable, URL] =
    ZIO
      .acquireRelease(ZIO.attemptBlocking {
        val generator = KeyPairGenerator.getInstance("RSA")
        generator.initialize(2048)
        val keys        = generator.generateKeyPair()
        val certificate = X509CertificateUtils.generateSelfSigned(
          new Issuer("localhost"),
          Date.from(Instant.now().minusSeconds(60)),
          Date.from(Instant.now().plusSeconds(3600)),
          keys.getPublic,
          keys.getPrivate
        )
        val store = KeyStore.getInstance("PKCS12")
        store.load(null, null)
        store.setKeyEntry("server", keys.getPrivate, Array.emptyCharArray, Array(certificate))
        val managers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm)
        managers.init(store, Array.emptyCharArray)
        val tls = SSLContext.getInstance("TLS")
        tls.init(managers.getKeyManagers, null, null)
        val server = HttpsServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress, 0), 0)
        server.setHttpsConfigurator(new HttpsConfigurator(tls))
        server.createContext(
          "/",
          exchange => {
            requests.incrementAndGet(): Unit
            exchange.sendResponseHeaders(204, -1L)
            exchange.close()
          }
        ): Unit
        server.start()
        server
      })(server => ZIO.attemptBlocking(server.stop(0)).orDie)
      .flatMap(server =>
        ZIO.fromEither(URL.decode(s"https://localhost:${server.getAddress.getPort}/"))
      )

  def spec = suite("CommonHttpClient")(
    test("refuses a server whose certificate no trusted authority signed") {
      // zio-http's error doesn't say why the connection failed. So the same
      // request is sent by a client that accepts any certificate too: that one
      // gets through, which leaves the certificate as the reason.
      val requests = new AtomicInteger(0)
      for {
        url        <- selfSignedServer(requests)
        httpClient <- TestServer.client(20.seconds, 1000)
        result     <- httpClient.send(Request.get(url)).either
        reached     = requests.get
        accepting  <- Client.default.build.map(_.get[Client])
        accepted   <- ZIO.scoped(accepting(Request.get(url)).map(_.status.code))
      } yield assertTrue(
        result.left.toOption.exists {
          case Failure.NoAnswer(_) => true
          case _                   => false
        },
        reached == 0,
        accepted == 204
      )
    },
    test("reads an answer up to the limit, and refuses a longer one") {
      for {
        url <- TestServer.start(
                 Routes(
                   Method.GET / "fits" -> handler(Response.text("a" * 1000)),
                   Method.GET / "long" -> handler(Response.text("a" * 1001))
                 )
               )
        httpClient <- TestServer.client(20.seconds, 1000)
        fits       <- httpClient.send(Request.get(url / "fits"))
        long       <- httpClient.send(Request.get(url / "long")).either
      } yield assertTrue(fits.body.length == 1000, long == Left(Failure.TooLarge))
    },
    test("gives up at the time limit") {
      for {
        asked <- Promise.make[Nothing, Unit]
        url   <- TestServer.start(
                 Routes(Method.GET / "" -> handler(asked.succeed(()) *> ZIO.never))
               )
        httpClient <- TestServer.client(3.seconds, 1000)
        result     <- httpClient.send(Request.get(url)).either
        reached    <- asked.isDone
      } yield assertTrue(result == Left(Failure.TimedOut), reached)
    },
    test("doesn't follow a redirect") {
      for {
        followed <- Promise.make[Nothing, Unit]
        url      <- TestServer.start(
                 Routes(
                   Method.GET / "" ->
                     handler(Response.redirect(URL.root / "elsewhere")),
                   Method.GET / "elsewhere" ->
                     handler(followed.succeed(()).as(Response.ok))
                 )
               )
        httpClient <- TestServer.client(20.seconds, 1000)
        answer     <- httpClient.send(Request.get(url))
        moved      <- followed.isDone
      } yield assertTrue(answer.status.isRedirection, !moved)
    }
  ) @@ TestAspect.withLiveClock

}
