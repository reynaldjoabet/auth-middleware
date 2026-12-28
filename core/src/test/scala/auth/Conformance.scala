package auth

import java.io.ByteArrayInputStream
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.security.cert.CertificateFactory
import java.security.MessageDigest
import java.time.Instant
import java.util.{Base64, UUID}

import scala.concurrent.duration.*

import auth.dpop.StatelessNonces
import auth.mtls.TrustedProxies
import com.nimbusds.jose.jwk.ECKey

/**
  * The authentication conformance suite: one list of requests and, for each, what a client must
  * see. Every service implementation runs it against its own middleware (the http4s service and the
  * ZIO service each have a `ConformanceSpec`), so two implementations that each pass make the same
  * decisions — status, challenge headers and body — without either depending on the other.
  *
  * Expectations are stated as the [[AuthError]] (or authenticated subject) the case must produce;
  * the wire form is derived from the shared [[AuthChallenge]]. DPoP is off in both runners.
  */
object Conformance {

  enum Denylist derives CanEqual {

    case Clear
    case Revoked(jti: String)
    case Down

  }

  /**
    * @param expected
    *   the error the request must be rejected with, or the subject it must authenticate as
    * @param proofs
    *   the `DPoP` headers, made when the case runs because a proof is valid for a minute
    * @param certificate
    *   the value of [[CertificateHeader]]
    * @param peer
    *   the address the connection comes from
    * @param sent
    *   how many times the same request is sent; `expected` is about the last answer
    */
  final case class Case(
      name: String,
      authorization: List[String],
      expected: Either[AuthError, String],
      target: String = "/me",
      denylist: Denylist = Denylist.Clear,
      setup: Setup = Setup.BearerOnly,
      proofs: () => List[String] = () => Nil,
      certificate: Option[String] = None,
      peer: String = TrustedPeer,
      spentProofs: SpentProofs = SpentProofs.InMemory,
      sent: Int = 1,
      keepsNonce: Boolean = false
  )

  /**
    * What a client observes: status, the challenge-related headers, the body, and whether the
    * answer carries a `DPoP-Nonce`.
    */
  final case class Seen(
      status: Int,
      headers: Map[String, String],
      body: String,
      nonceIssued: Boolean
  )

  val Realm: String = "api"

  /**
    * Requests are sent as `GET /me` with this `Host`, as they arrive from a proxy that ended TLS.
    */
  val Host: String = "api.test.example"

  val TrustedPeer: String   = "10.1.2.3"
  val UntrustedPeer: String = "203.0.113.7"

  val CertificateHeader: String = "X-Forwarded-Client-Cert"

  lazy val proxies: TrustedProxies =
    TrustedProxies.parse("10.0.0.0/8").fold(sys.error, identity)

  /**
    * Shared by the cases and the services under test, so that a case can present a valid nonce.
    */
  lazy val nonces: StatelessNonces = new StatelessNonces(StatelessNonces.randomKey())

  /**
    * The other parts of the middleware's configuration, for one case.
    */
  enum Setup(
      val dpop: Boolean,
      val nonces: Boolean,
      val certificates: Boolean,
      val policy: SenderConstraintPolicy
  ) derives CanEqual {

    case BearerOnly        extends Setup(false, false, false, SenderConstraintPolicy.EnforceWhenBound)
    case DpopAndMtls       extends Setup(true, false, true, SenderConstraintPolicy.EnforceWhenBound)
    case DpopWithNonces    extends Setup(true, true, true, SenderConstraintPolicy.EnforceWhenBound)
    case AlwaysConstrained extends Setup(true, false, true, SenderConstraintPolicy.Required)

  }

  /**
    * The single-use store for proofs.
    */
  enum SpentProofs derives CanEqual {
    case InMemory, Down
  }

  /**
    * The headers compared; anything else (dates, request ids, lengths) is framework detail.
    */
  val Compared: List[String] = List("WWW-Authenticate", "Cache-Control", "Retry-After")

  /**
    * The protected route every runner mounts at `/me` answers with this body.
    */
  def body(context: AuthContext): String = s"sub=${context.subject}"

  def expected(testCase: Case): Seen =
    testCase.expected match {
      case Right(subject)  => Seen(200, Map.empty, s"sub=$subject", nonceIssued(testCase))
      case Left(authError) =>
        val authChallenge =
          AuthChallenge.of(
            authError,
            Realm,
            dpopAlgs = Option.when(testCase.setup.dpop)("ES256 PS256")
          )
        Seen(
          authChallenge.status,
          authChallenge.headers.filter { case (name, _) => Compared.contains(name) }.toMap,
          authChallenge.jsonBody.getOrElse(""),
          nonceIssued(testCase)
        )
    }

  // RFC 9449 §8.2: with nonces on, an answer to a DPoP request carries a new one,
  // whatever the answer is, unless the client should keep the one it presented.
  private def nonceIssued(testCase: Case): Boolean =
    testCase.setup.nonces && !testCase.keepsNonce && testCase.authorization.exists(
      _.toLowerCase.startsWith("dpop ")
    )

  lazy val cases: List[Case] = bearerCases ++ proofCases ++ nonceCases ++ certificateCases

  private lazy val bearerCases: List[Case] = {
    import TestTokens.*
    def bearer(token: String) = List(s"Bearer $token")
    List(
      Case("valid bearer token", bearer(sign(claims())), Right(subject)),
      Case("lowercase scheme", List(s"bearer ${sign(claims())}"), Right(subject)),
      Case("no credentials", Nil, Left(AuthError.MissingToken)),
      Case(
        "signed by an unknown key",
        bearer(sign(claims(), key = rogueKey)),
        Left(AuthError.InvalidToken.Rejected)
      ),
      Case(
        "expired",
        bearer(sign(claims(expiresIn = (-10).minutes))),
        Left(AuthError.InvalidToken.Rejected)
      ),
      Case(
        "token in the query string",
        bearer(sign(claims())),
        Left(AuthError.InvalidRequest.TokenInQuery),
        target = "/me?access_token=abc"
      ),
      Case(
        "two Authorization headers",
        bearer(sign(claims())) ++ bearer(sign(claims())),
        Left(AuthError.InvalidRequest.MultipleCredentials)
      ),
      Case("Basic scheme", List("Basic dXNlcjpwYXNz"), Left(AuthError.InvalidToken.WrongScheme)),
      Case(
        "DPoP scheme while DPoP is off",
        List(s"DPoP ${sign(claims())}"),
        Left(AuthError.InvalidToken.WrongScheme)
      ),
      Case("unparseable header", List("Bearer a b"), Left(AuthError.MissingToken)),
      Case(
        "oversized token",
        List("Bearer " + "a" * 9000),
        Left(AuthError.InvalidToken.Oversized)
      ),
      Case(
        "DPoP-bound token presented as Bearer",
        bearer(sign(dpopBoundClaims())),
        Left(AuthError.InvalidToken.DpopBindingRequired)
      ),
      Case(
        "certificate-bound token presented as Bearer",
        bearer(sign(mtlsBoundClaims(certificateThumbprint(clientCertPem)))),
        Left(AuthError.InvalidToken.CertificateBindingFailed)
      ),
      Case(
        "revoked token",
        bearer(sign(claims(jti = Some("jti-conformance-revoked")))),
        Left(AuthError.InvalidToken.Revoked),
        denylist = Denylist.Revoked("jti-conformance-revoked")
      ),
      Case(
        "revocation store unavailable (fail closed)",
        bearer(sign(claims(jti = Some("jti-conformance-down")))),
        Left(AuthError.ValidationUnavailable),
        denylist = Denylist.Down
      )
    )
  }

  /**
    * The denylist answer a runner's store must give for `jti` in state `state`.
    */
  def isRevoked(state: Denylist, jti: String): Either[Throwable, Boolean] =
    state match {
      case Denylist.Clear         => Right(false)
      case Denylist.Revoked(that) => Right(that == jti)
      case Denylist.Down          => Left(new java.util.concurrent.TimeoutException("store stalled"))
    }

  private val subject = "user-123"

  private lazy val dpopToken: String = TestTokens.sign(TestTokens.dpopBoundClaims())

  private def proof(
      token: String = dpopToken,
      method: String = "GET",
      htu: String = s"https://$Host/me",
      key: ECKey = TestTokens.dpopKey,
      jti: String = UUID.randomUUID().toString,
      issued: FiniteDuration = 0.seconds,
      nonce: Option[String] = None
  ): String =
    TestTokens.dpopProof(
      method,
      htu,
      token,
      key = key,
      jti = jti,
      iatOffset = issued,
      nonce = nonce
    )

  private lazy val proofCases: List[Case] = {
    import Setup.*
    def dpop(name: String, expected: Either[AuthError, String])(proofs: => List[String]) =
      Case(name, List(s"DPoP $dpopToken"), expected, setup = DpopAndMtls, proofs = () => proofs)
    val rejected  = Left(AuthError.InvalidDpopProof.Rejected)
    val malformed = Left(AuthError.InvalidDpopProof.Malformed)
    val once      = proof()
    List(
      dpop("DPoP: valid proof", Right(subject))(List(proof())),
      dpop("DPoP: the same proof twice", rejected)(List(once)).copy(sent = 2),
      dpop("DPoP: no proof", Left(AuthError.InvalidDpopProof.Missing))(Nil),
      dpop("DPoP: two proofs", malformed)(List(proof(), proof())),
      dpop("DPoP: not a JWT", malformed)(List("nonsense")),
      dpop("DPoP: oversized proof", malformed)(List("a" * 5000)),
      dpop("DPoP: another method", rejected)(List(proof(method = "POST"))),
      dpop("DPoP: another host", rejected)(List(proof(htu = "https://evil.example/me"))),
      dpop("DPoP: another path", rejected)(List(proof(htu = s"https://$Host/other"))),
      dpop("DPoP: http instead of https", rejected)(List(proof(htu = s"http://$Host/me"))),
      dpop("DPoP: too old", rejected)(List(proof(issued = (-10).minutes))),
      dpop("DPoP: from the future", rejected)(List(proof(issued = 10.minutes))),
      dpop("DPoP: made for another token", rejected)(List(proof(token = "another"))),
      dpop("DPoP: signed with another key", rejected)(
        List(proof(key = TestTokens.rogueDpopKey))
      ),
      dpop("DPoP: store of used proofs unavailable", Left(AuthError.ValidationUnavailable))(
        List(proof())
      ).copy(spentProofs = SpentProofs.Down),
      dpop("DPoP: token without a binding", Left(AuthError.InvalidToken.NotDpopBound))(
        List(proof())
      ).copy(authorization = List(s"DPoP ${TestTokens.sign(TestTokens.claims())}")),
      dpop("DPoP: bound token sent as Bearer", Left(AuthError.InvalidToken.DpopBindingRequired))(
        List(proof())
      ).copy(authorization = List(s"Bearer $dpopToken")),
      Case(
        "DPoP on: no credentials, both schemes offered",
        Nil,
        Left(AuthError.MissingToken),
        setup = DpopAndMtls
      ),
      Case(
        "DPoP on: plain bearer token",
        List(s"Bearer ${TestTokens.sign(TestTokens.claims())}"),
        Right(subject),
        setup = DpopAndMtls
      ),
      Case(
        "binding required: plain bearer token",
        List(s"Bearer ${TestTokens.sign(TestTokens.claims())}"),
        Left(AuthError.InvalidToken.SenderConstraintRequired),
        setup = AlwaysConstrained
      ),
      dpop("binding required: valid proof", Right(subject))(List(proof()))
        .copy(setup = AlwaysConstrained)
    )
  }

  private lazy val nonceCases: List[Case] = {
    def withNonce(name: String, expected: Either[AuthError, String])(nonce: => Option[String]) =
      Case(
        name,
        List(s"DPoP $dpopToken"),
        expected,
        setup = Setup.DpopWithNonces,
        proofs = () => List(proof(nonce = nonce))
      )
    def made(at: Instant = Instant.now(), by: StatelessNonces = nonces): Option[String] =
      Some(by.create(at).value)
    // The nonce in the answer is new each time; the cases compare everything else.
    val challenge = Left(AuthError.UseDpopNonce(DpopNonce("any")))
    val sameProof = proof(nonce = made())
    List(
      withNonce("nonce: new, so the client keeps it", Right(subject))(made())
        .copy(keepsNonce = true),
      withNonce("nonce: past half its lifetime, so it is replaced", Right(subject))(
        made(at = Instant.now().minusSeconds(200))
      ),
      withNonce("nonce: none in the proof", challenge)(None),
      withNonce("nonce: expired", challenge)(made(at = Instant.now().minusSeconds(3600))),
      withNonce("nonce: not one of ours", challenge)(Some("forged")),
      withNonce("nonce: made with another key", challenge)(
        made(by = new StatelessNonces(StatelessNonces.randomKey()))
      ),
      withNonce("nonce: the same proof twice", Left(AuthError.InvalidDpopProof.Rejected))(None)
        .copy(proofs = () => List(sameProof), sent = 2, keepsNonce = true),
      Case(
        "nonce: a bearer answer carries none",
        List(s"Bearer ${TestTokens.sign(TestTokens.claims())}"),
        Right(subject),
        setup = Setup.DpopWithNonces
      )
    )
  }

  private lazy val certificateCases: List[Case] = {
    import TestTokens.{clientCertPem, otherCertPem}
    val token                                                                                 = TestTokens.sign(TestTokens.mtlsBoundClaims(certificateThumbprint(clientCertPem)))
    val failed                                                                                = Left(AuthError.InvalidToken.CertificateBindingFailed)
    def bound(name: String, expected: Either[AuthError, String], certificate: Option[String]) =
      Case(
        name,
        List(s"Bearer $token"),
        expected,
        setup = Setup.DpopAndMtls,
        certificate = certificate.map(URLEncoder.encode(_, StandardCharsets.UTF_8))
      )
    List(
      bound("mTLS: the certificate the token is bound to", Right(subject), Some(clientCertPem)),
      bound("mTLS: another certificate", failed, Some(otherCertPem)),
      bound("mTLS: no certificate", failed, None),
      bound("mTLS: not a certificate", failed, Some("nonsense")),
      bound("mTLS: header from an untrusted peer", failed, Some(clientCertPem))
        .copy(peer = UntrustedPeer),
      bound(
        "mTLS: bound token sent with the DPoP scheme",
        Left(AuthError.InvalidToken.NotDpopBound),
        Some(clientCertPem)
      ).copy(authorization = List(s"DPoP $token")),
      bound("mTLS: accepted where a binding is required", Right(subject), Some(clientCertPem))
        .copy(setup = Setup.AlwaysConstrained)
    )
  }

  // RFC 8705 x5t#S256: base64url(SHA-256(DER certificate)).
  private def certificateThumbprint(pem: String): String = {
    val certificate = CertificateFactory
      .getInstance("X.509")
      .generateCertificate(new ByteArrayInputStream(pem.getBytes(StandardCharsets.US_ASCII)))
    Base64.getUrlEncoder.withoutPadding.encodeToString(
      MessageDigest.getInstance("SHA-256").digest(certificate.getEncoded)
    )
  }

}
