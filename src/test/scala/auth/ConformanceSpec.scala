package auth

import java.util.concurrent.TimeoutException

import cats.effect.{IO, Resource}
import cats.effect.unsafe.implicits.global

import com.comcast.ip4s.*
import auth.accesstoken.AccessTokenValidator
import auth.dpop.*
import auth.mtls.ClientCertificates
import auth.revocation.TokenDenylist
import munit.FunSuite
import org.http4s.{AuthedRoutes, Header, Headers, HttpApp, Method, Request, Uri}
import org.http4s.dsl.io.*
import org.typelevel.ci.CIString

/**
  * The shared [[Conformance]] suite against this service's http4s middleware. The ZIO service runs
  * the same cases against its own; passing both means the two make the same decisions.
  */
class ConformanceSpec extends FunSuite {

  import TestTokens.*

  private def app(testCase: Conformance.Case): Resource[IO, HttpApp[IO]] = {
    val tokenDenylist = new TokenDenylist[IO] {
      def isRevoked(tokenId: String): IO[Boolean] =
        IO(Conformance.isRevoked(testCase.denylist, tokenId)).flatMap(IO.fromEither)
    }
    val dpopNonceValidator = new DpopNonceValidator[IO] {
      def createNonce: IO[DpopNonce]                                          = IO.realTimeInstant.map(Conformance.nonces.create)
      def validateNonce(presented: Option[String]): IO[NonceValidationResult] =
        IO.realTimeInstant.map(Conformance.nonces.check(presented, _))
      def nextNonce(presented: Option[String]): IO[Option[DpopNonce]] =
        IO.realTimeInstant.map(Conformance.nonces.next(presented, _))
    }
    val unavailable: DpopJtiStore[IO] = (_, _) => IO.raiseError(new TimeoutException("stalled"))
    DpopVerifier
      .default[IO](
        DpopConfig(),
        AuthEvents.noop[IO],
        dpopNonceValidator = Option.when(testCase.setup.nonces)(dpopNonceValidator),
        jtiStore = Option.when(testCase.usedProofs == Conformance.UsedProofs.Down)(unavailable)
      )
      .map { verifier =>
        AccessTokenAuth
          .middleware[IO](
            AccessTokenValidator
              .withKeySource[IO](config, keySource, AuthEvents.noop[IO], tokenDenylist),
            AuthEvents.noop[IO],
            realm = Conformance.Realm,
            senderConstraint = testCase.setup.policy,
            dpopVerifier = Option.when(testCase.setup.dpop)(verifier),
            clientCertificates = Option.when(testCase.setup.certificates)(
              ClientCertificates.fromForwardedHeader[IO](Conformance.proxies)
            )
          )(AuthedRoutes.of[AuthContext, IO] { case GET -> Root / "me" as context =>
            Ok(Conformance.body(context))
          })
          .orNotFound
      }
  }

  private def request(testCase: Conformance.Case): Request[IO] = {
    val headers =
      testCase.authorization.map("Authorization" -> _) ++ testCase.proofs().map("DPoP" -> _) ++
        testCase.certificate.map(Conformance.CertificateHeader -> _) :+ ("Host" -> Conformance.Host)
    val peer = IpAddress.fromString(testCase.peer).getOrElse(fail(testCase.peer))
    Request[IO](Method.GET, Uri.unsafeFromString(testCase.target))
      .withHeaders(Headers(headers.map((name, value) => Header.Raw(CIString(name), value))))
      .withAttribute(
        Request.Keys.ConnectionInfo,
        Request.Connection(
          local = SocketAddress(ipv4"10.9.9.9", port"8080"),
          remote = SocketAddress(peer, port"40000"),
          secure = false
        )
      )
  }

  private def seen(testCase: Conformance.Case): Conformance.Seen =
    app(testCase)
      .use(running => running.run(request(testCase)).replicateA(testCase.sent).map(_.last))
      .flatMap(response =>
        response
          .as[String]
          .map(body =>
            Conformance.Seen(
              response.status.code,
              Conformance.Compared
                .flatMap(name => response.headers.get(CIString(name)).map(name -> _.head.value))
                .toMap,
              body,
              nonceIssued = response.headers.get(CIString("DPoP-Nonce")).isDefined
            )
          )
      )
      .unsafeRunSync()

  Conformance.cases.foreach { testCase =>
    test(s"conformance: ${testCase.name}")(
      assertEquals(seen(testCase), Conformance.expected(testCase))
    )
  }

}
