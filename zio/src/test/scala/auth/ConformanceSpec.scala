package auth

import java.net.InetAddress
import java.time.Instant
import java.util.concurrent.TimeoutException

import auth.dpop.*
import auth.mtls.ClientCertificates
import zio.{Chunk, Task, UIO, ZIO}
import zio.http.{handler, withContext, Header, Headers, Method, Request, Response, Routes, URL}
import zio.test.*
import zio.test.Assertion.equalTo

/**
  * The shared [[Conformance]] suite against this service's zio-http middleware. The http4s service
  * runs the same cases against its own; passing both means the two make the same decisions.
  */
object ConformanceSpec extends ZIOSpecDefault {

  import TestTokens.*

  private val events = new AuthEvents()

  private def app(c: Conformance.Case): UIO[Routes[Any, Response]] = {
    val denylist: TokenDenylist =
      tokenId => ZIO.suspend(ZIO.fromEither(Conformance.isRevoked(c.denylist, tokenId)))
    val nonces =
      Option.when(c.setup.nonces)(DpopNonceValidator.stateless(Conformance.nonces))
    val unavailable: DpopJtiStore = (_, _) => ZIO.fail(new TimeoutException("stalled"))
    for {
      spent <- c.spentProofs match {
                 case Conformance.SpentProofs.InMemory => DpopJtiStore.inMemory
                 case Conformance.SpentProofs.Down     => ZIO.succeed(unavailable)
               }
      dpop <- DpopVerifier.make(DpopConfig(), spent, nonces, events)
    } yield new AccessTokenAuth(
      new AccessTokenValidator(config, keySource, denylist, events),
      events,
      realm = Conformance.Realm,
      policy = c.setup.policy,
      dpop = Option.when(c.setup.dpop)(dpop),
      certificates = Option.when(c.setup.certificates)(
        ClientCertificates.fromForwardedHeader(Conformance.proxies, Conformance.CertificateHeader)
      )
    ).middleware(
      Routes(
        Method.GET / "me" -> handler((_: Request) =>
          withContext((ctx: AuthContext) => Response.text(Conformance.body(ctx)))
        )
      )
    )
  }

  private def request(c: Conformance.Case): Task[Request] = {
    val headers =
      c.authorization.map("Authorization" -> _) ++ c.proofs().map("DPoP" -> _) ++
        c.certificate.map(Conformance.CertificateHeader -> _) :+ ("Host" -> Conformance.Host)
    ZIO
      .fromEither(URL.decode(c.target))
      .map(url =>
        Request
          .get(url)
          .addHeaders(Headers(headers.map((name, value) => Header.Custom(name, value))*))
          .copy(remoteAddress = Some(InetAddress.getByName(c.peer)))
      )
  }

  private def seen(c: Conformance.Case): Task[Conformance.Seen] =
    for {
      // Nonces are dated with ZIO's clock, which starts at 1970 in tests; the
      // tokens and proofs are dated with the system clock.
      now     <- ZIO.succeed(Instant.now())
      _       <- TestClock.setTime(now)
      routes  <- app(c)
      sent    <- request(c)
      answers <- ZIO.replicateZIO(c.sent)(ZIO.scoped(routes.runZIO(sent)))
      response = answers.last
      body    <- response.body.asString
    } yield Conformance.Seen(
      response.status.code,
      Conformance.Compared
        .flatMap(name => response.headers.rawHeaders(name).headOption.map(name -> _))
        .toMap,
      body,
      nonceIssued = response.headers.rawHeaders("DPoP-Nonce").nonEmpty
    )

  def spec = suite("Conformance")(
    Chunk.fromIterable(Conformance.cases).map { c =>
      test(c.name)(seen(c).map(answer => assert(answer)(equalTo(Conformance.expected(c)))))
    }
  )

}
