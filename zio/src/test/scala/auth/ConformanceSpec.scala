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

  private def app(testCase: Conformance.Case): UIO[Routes[Any, Response]] = {
    val tokenDenylist: TokenDenylist =
      tokenId => ZIO.suspend(ZIO.fromEither(Conformance.isRevoked(testCase.denylist, tokenId)))
    val dpopNonceValidator =
      Option.when(testCase.setup.nonces)(DpopNonceValidator.stateless(Conformance.nonces))
    val unavailable: DpopJtiStore = (_, _) => ZIO.fail(new TimeoutException("stalled"))
    for {
      dpopJtiStore <- testCase.usedProofs match {
                        case Conformance.UsedProofs.InMemory => DpopJtiStore.inMemory
                        case Conformance.UsedProofs.Down     => ZIO.succeed(unavailable)
                      }
      dpop <- DpopVerifier.make(DpopConfig(), dpopJtiStore, dpopNonceValidator, events)
    } yield new AccessTokenAuth(
      new AccessTokenValidator(config, keySource, tokenDenylist, events),
      events,
      realm = Conformance.Realm,
      policy = testCase.setup.policy,
      dpop = Option.when(testCase.setup.dpop)(dpop),
      certificates = Option.when(testCase.setup.certificates)(
        ClientCertificates.fromForwardedHeader(Conformance.proxies, Conformance.CertificateHeader)
      )
    ).middleware(
      Routes(
        Method.GET / "me" -> handler((_: Request) =>
          withContext((context: AuthContext) => Response.text(Conformance.body(context)))
        )
      )
    )
  }

  private def request(testCase: Conformance.Case): Task[Request] = {
    val headers =
      testCase.authorization.map("Authorization" -> _) ++ testCase.proofs().map("DPoP" -> _) ++
        testCase.certificate.map(Conformance.CertificateHeader -> _) :+ ("Host" -> Conformance.Host)
    ZIO
      .fromEither(URL.decode(testCase.target))
      .map(url =>
        Request
          .get(url)
          .addHeaders(Headers(headers.map((name, value) => Header.Custom(name, value))*))
          .copy(remoteAddress = Some(InetAddress.getByName(testCase.peer)))
      )
  }

  private def seen(testCase: Conformance.Case): Task[Conformance.Seen] =
    for {
      // Nonces are dated with ZIO's clock, which starts at 1970 in tests; the
      // tokens and proofs are dated with the system clock.
      now     <- ZIO.succeed(Instant.now())
      _       <- TestClock.setTime(now)
      routes  <- app(testCase)
      sent    <- request(testCase)
      answers <- ZIO.replicateZIO(testCase.sent)(ZIO.scoped(routes.runZIO(sent)))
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
    Chunk.fromIterable(Conformance.cases).map { testCase =>
      test(testCase.name)(
        seen(testCase).map(answer => assert(answer)(equalTo(Conformance.expected(testCase))))
      )
    }
  )

}
