package auth
package dpop

import java.util.{Date, UUID}

import scala.concurrent.duration.*

import cats.effect.kernel.Resource
import cats.effect.IO

import auth.dpop.{DpopConfig, DpopVerifier}
import auth.mtls.Mtls
import com.nimbusds.jose.{JWSAlgorithm, JWSHeader}
import com.nimbusds.jose.crypto.ECDSASigner
import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jwt.{JWTClaimsSet, SignedJWT}
import org.http4s.HttpApp
import org.http4s.Method
import org.http4s.Request
import org.http4s.Response
import org.http4s.Status
import org.typelevel.ci.*

class DpopVerifierSpec extends DpopBaseSuite {

  import TestTokens.*

  private def assertDpopRejected(response: Response[IO]): IO[Unit] = IO {
    assertEquals(response.status, Status.Unauthorized)
    assert(
      challengeOf(response).contains("""error="invalid_dpop_proof""""),
      challengeOf(response)
    )
  }

  test("accepts a DPoP-bound token with a valid proof") {
    val token = sign(dpopBoundClaims())
    app().use { httpApp =>
      for {
        response <- httpApp.run(
                      dpopRequest(token, dpopProof("GET", accountsUri.renderString, token))
                    )
        _     = assertEquals(response.status, Status.Ok)
        body <- response.as[String]
      } yield assertEquals(body, "user-123")
    }
  }

  test("rejects an mTLS-bound token presented under the DPoP scheme") {
    // (Dpop, MutualTls) is the scheme×binding cell an mTLS token can never
    // legally hit: RFC 8705 tokens ride the Bearer scheme. The proof is
    // irrelevant — the token is rejected on the scheme/binding mismatch before
    // any proof verification.
    val x5t = Mtls.thumbprint(
      Mtls.parsePem(clientCertPem).getOrElse(fail("test cert must parse"))
    )
    val token = sign(mtlsBoundClaims(x5t))
    app().use { httpApp =>
      httpApp.run(dpopRequest(token, "unused-proof")).map { response =>
        assertEquals(response.status, Status.Unauthorized)
        assert(
          challengeOf(response).contains("""error="invalid_token""""),
          challengeOf(response)
        )
      }
    }
  }

  test("rejects a replayed proof (same jti)") {
    val token = sign(dpopBoundClaims())
    val proof = dpopProof("GET", accountsUri.renderString, token)
    app().use { httpApp =>
      for {
        first <- httpApp.run(dpopRequest(token, proof))
        _      = assertEquals(first.status, Status.Ok)
        again <- httpApp.run(dpopRequest(token, proof))
        _     <- assertDpopRejected(again)
      } yield ()
    }
  }

  test("rejects a proof whose htm does not match the request method") {
    val token = sign(dpopBoundClaims())
    app().use(
      _.run(
        dpopRequest(token, dpopProof("POST", accountsUri.renderString, token))
      ).flatMap(assertDpopRejected)
    )
  }

  test("rejects a proof whose htu does not match the request URI") {
    val token = sign(dpopBoundClaims())
    app().use(
      _.run(
        dpopRequest(
          token,
          dpopProof("GET", "https://evil.example/accounts", token)
        )
      ).flatMap(assertDpopRejected)
    )
  }

  test("rejects a stale proof") {
    val token = sign(dpopBoundClaims())
    val proof =
      dpopProof("GET", accountsUri.renderString, token, iatOffset = (-10).minutes)
    app().use(_.run(dpopRequest(token, proof)).flatMap(assertDpopRejected))
  }

  test("rejects a proof whose iat is in the future") {
    val token = sign(dpopBoundClaims())
    val proof =
      dpopProof("GET", accountsUri.renderString, token, iatOffset = 10.minutes)
    app().use(_.run(dpopRequest(token, proof)).flatMap(assertDpopRejected))
  }

  test("rejects a proof whose ath hashes a different access token") {
    val token = sign(dpopBoundClaims())
    val proof = dpopProof(
      "GET",
      accountsUri.renderString,
      token,
      ath = Some(DpopVerifier.accessTokenHash("a-different-token"))
    )
    app().use(_.run(dpopRequest(token, proof)).flatMap(assertDpopRejected))
  }

  test(
    "rejects a proof signed by a key other than the one the token is bound to"
  ) {
    val token = sign(dpopBoundClaims())
    val proof =
      dpopProof("GET", accountsUri.renderString, token, key = rogueDpopKey)
    app().use(_.run(dpopRequest(token, proof)).flatMap(assertDpopRejected))
  }

  test("rejects a proof whose typ is not dpop+jwt") {
    val token = sign(dpopBoundClaims())
    val proof = dpopProof(
      "GET",
      accountsUri.renderString,
      token,
      typ = JOSEObjectType.JWT
    )
    app().use(_.run(dpopRequest(token, proof)).flatMap(assertDpopRejected))
  }

  test("rejects a missing DPoP proof header") {
    val token       = sign(dpopBoundClaims())
    val httpRequest = Request[IO](Method.GET, accountsUri)
      .putHeaders(org.http4s.Header.Raw(ci"Authorization", s"DPoP $token"))
    app().use(_.run(httpRequest).flatMap(assertDpopRejected))
  }

  test("rejects multiple DPoP proof headers") {
    val token       = sign(dpopBoundClaims())
    val proof       = dpopProof("GET", accountsUri.renderString, token)
    val httpRequest = Request[IO](Method.GET, accountsUri).putHeaders(
      org.http4s.Header.Raw(ci"Authorization", s"DPoP $token"),
      org.http4s.Header.Raw(ci"DPoP", proof),
      org.http4s.Header.Raw(ci"DPoP", proof)
    )
    app().use(_.run(httpRequest).flatMap(assertDpopRejected))
  }

  test("rejects an oversized DPoP proof before parsing") {
    val token = sign(dpopBoundClaims())
    app().use(_.run(dpopRequest(token, "x" * 5000)).flatMap(assertDpopRejected))
  }

  test("rejects a DPoP-bound token presented as Bearer (binding downgrade)") {
    val token = sign(dpopBoundClaims())
    app().use { httpApp =>
      httpApp.run(bearerRequest(token)).map { response =>
        assertEquals(response.status, Status.Unauthorized)
        assert(
          challengeOf(response).contains("""error="invalid_token""""),
          challengeOf(response)
        )
      }
    }
  }

  test("rejects the DPoP scheme when the token carries no cnf.jkt binding") {
    val token = sign(claims())
    app().use(
      _.run(
        dpopRequest(token, dpopProof("GET", accountsUri.renderString, token))
      ).map { response =>
        assertEquals(response.status, Status.Unauthorized)
      }
    )
  }

  test("rejects the DPoP scheme when DPoP is not enabled on the middleware") {
    val plainApp = AccessTokenAuth
      .middleware(validator, AuthEvents.noop[IO])
      .apply(routes)
      .orNotFound
    val token = sign(dpopBoundClaims())
    plainApp
      .run(
        dpopRequest(token, dpopProof("GET", accountsUri.renderString, token))
      )
      .map { response =>
        assertEquals(response.status, Status.Unauthorized)
        assert(
          challengeOf(response).contains("""error="invalid_token""""),
          challengeOf(response)
        )
      }
  }

  test("Required policy rejects plain bearer tokens") {
    val token = sign(claims())
    app(SenderConstraintPolicy.Required).use { httpApp =>
      httpApp.run(bearerRequest(token)).map { response =>
        assertEquals(response.status, Status.Unauthorized)
        assert(
          challengeOf(response).contains("sender-constrained"),
          challengeOf(response)
        )
      }
    }
  }

  test("Required policy accepts a DPoP-bound token with a valid proof") {
    val token = sign(dpopBoundClaims())
    app(SenderConstraintPolicy.Required).use(
      _.run(
        dpopRequest(token, dpopProof("GET", accountsUri.renderString, token))
      ).map { response =>
        assertEquals(response.status, Status.Ok)
      }
    )
  }

  test(
    "DpopConfig rejects a non-EC/RSA algorithm (EdDSA, unsupported by the Nimbus verifier)"
  ) {
    intercept[IllegalArgumentException](
      DpopConfig(allowedAlgorithms = Set(com.nimbusds.jose.JWSAlgorithm.EdDSA))
    )
  }

  test("the missing-credentials challenge advertises both Bearer and DPoP") {
    app().use { httpApp =>
      httpApp.run(Request[IO](Method.GET, accountsUri)).map { response =>
        assertEquals(response.status, Status.Unauthorized)
        assert(
          challengeOf(response).contains("""Bearer realm="api""""),
          challengeOf(response)
        )
        assert(
          challengeOf(response).contains("""DPoP algs="ES256 PS256""""),
          challengeOf(response)
        )
      }
    }
  }

  // -- Required proof claims: each must be present (RFC 9449 §4.2-4.3) --------

  /**
    * Sign an arbitrary claims set as a dpop+jwt proof with the bound key, so a test can omit an
    * individual required claim (which `dpopProof` always sets).
    */
  private def signProof(claims: JWTClaimsSet): String = {
    val jwt = new SignedJWT(
      new JWSHeader.Builder(JWSAlgorithm.ES256)
        .`type`(new JOSEObjectType("dpop+jwt"))
        .jwk(dpopKey.toPublicJWK)
        .build(),
      claims
    )
    jwt.sign(new ECDSASigner(dpopKey))
    jwt.serialize()
  }

  /**
    * A proof over `token` that includes each required claim unless toggled off.
    */
  private def proofWith(
      token: String,
      jti: Boolean = true,
      htm: Boolean = true,
      htu: Boolean = true,
      iat: Boolean = true,
      ath: Boolean = true
  ): String = {
    var builder = new JWTClaimsSet.Builder()
    if (jti) builder = builder.jwtID(UUID.randomUUID.toString)
    if (htm) builder = builder.claim("htm", "GET")
    if (htu) builder = builder.claim("htu", accountsUri.renderString)
    if (iat) builder = builder.issueTime(new Date())
    if (ath) builder = builder.claim("ath", DpopVerifier.accessTokenHash(token))
    signProof(builder.build())
  }

  private def assertProofRejected(mkProof: String => String): IO[Unit] = {
    val token = sign(dpopBoundClaims())
    app().use(
      _.run(dpopRequest(token, mkProof(token))).flatMap(assertDpopRejected)
    )
  }

  test("rejects a proof with no jti") {
    assertProofRejected(accessToken => proofWith(accessToken, jti = false))
  }
  test("rejects a proof with no htm") {
    assertProofRejected(accessToken => proofWith(accessToken, htm = false))
  }
  test("rejects a proof with no htu") {
    assertProofRejected(accessToken => proofWith(accessToken, htu = false))
  }
  test("rejects a proof with no iat") {
    assertProofRejected(accessToken => proofWith(accessToken, iat = false))
  }
  test("rejects a proof with no ath (would unbind it from the access token)") {
    assertProofRejected(accessToken => proofWith(accessToken, ath = false))
  }

  test("sanity: proofWith with all claims present is accepted") {
    val token = sign(dpopBoundClaims())
    app().use(
      _.run(dpopRequest(token, proofWith(token))).map(response =>
        assertEquals(response.status, Status.Ok)
      )
    )
  }

  // -- Injected shared jti store (multi-node replay) ---------------------------

  /**
    * A trivial shared [[DpopJtiStore]], standing in for a Redis-backed one: two verifier instances
    * (two "nodes") pointed at the same map see each other's spent jtis.
    */
  private def sharedStore(): DpopJtiStore[IO] = {
    val seen =
      new java.util.concurrent.ConcurrentHashMap[String, java.lang.Boolean]()
    new DpopJtiStore[IO] {
      def markUsed(key: String, retention: FiniteDuration): IO[Boolean] =
        IO(seen.putIfAbsent(key, java.lang.Boolean.TRUE) == null)
    }
  }

  /**
    * A middleware "node" whose verifier uses the supplied jti store (or the default per-node
    * in-memory one when `None`).
    */
  private def node(
      dpopJtiStore: Option[DpopJtiStore[IO]]
  ): Resource[IO, HttpApp[IO]] =
    DpopVerifier
      .default[IO](
        DpopConfig(),
        AuthEvents.noop[IO],
        jtiStore = dpopJtiStore
      )
      .map { verifier =>
        AccessTokenAuth
          .middleware(
            validator,
            AuthEvents.noop[IO],
            dpopVerifier = Some(verifier)
          )
          .apply(routes)
          .orNotFound
      }

  test(
    "a shared jti store catches a proof replayed onto another node"
  ) {
    val token   = sign(dpopBoundClaims())
    val proof   = dpopProof("GET", accountsUri.renderString, token)
    val shared  = sharedStore()
    val cluster = for {
      firstNode  <- node(Some(shared))
      secondNode <- node(Some(shared))
    } yield (firstNode, secondNode)
    cluster.use { case (nodeA, nodeB) =>
      for {
        first <- nodeA.run(dpopRequest(token, proof))
        _      = assertEquals(first.status, Status.Ok)
        // Same proof to a *different* node: rejected, the store is shared.
        replay <- nodeB.run(dpopRequest(token, proof))
        _      <- assertDpopRejected(replay)
      } yield ()
    }
  }

  test("the default per-node store does NOT catch a cross-node replay") {
    val token   = sign(dpopBoundClaims())
    val proof   = dpopProof("GET", accountsUri.renderString, token)
    val cluster = for {
      firstNode  <- node(None)
      secondNode <- node(None)
    } yield (firstNode, secondNode)
    cluster.use { case (nodeA, nodeB) =>
      for {
        first <- nodeA.run(dpopRequest(token, proof))
        _      = assertEquals(first.status, Status.Ok)
        // Each node has its own in-memory store, so node B never saw the jti —
        // the gap the injected shared store closes.
        replay <- nodeB.run(dpopRequest(token, proof))
        _       = assertEquals(replay.status, Status.Ok)
      } yield ()
    }
  }

  test("a replayed proof is rejected by the default in-memory store") {
    val token = sign(dpopBoundClaims())
    val proof = dpopProof("GET", accountsUri.renderString, token)
    node(None).use { httpApp =>
      for {
        first  <- httpApp.run(dpopRequest(token, proof))
        _       = assertEquals(first.status, Status.Ok)
        replay <- httpApp.run(dpopRequest(token, proof))
        _      <- assertDpopRejected(replay)
      } yield ()
    }
  }

  test("an unreachable jti store fails closed with 503, never accepting the proof") {
    val token              = sign(dpopBoundClaims())
    val proof              = dpopProof("GET", accountsUri.renderString, token)
    val brokenDpopJtiStore = new DpopJtiStore[IO] {
      def markUsed(key: String, retention: FiniteDuration): IO[Boolean] =
        IO.raiseError(new java.util.concurrent.TimeoutException("redis stalled"))
    }
    node(Some(brokenDpopJtiStore)).use(
      _.run(dpopRequest(token, proof))
        .map(response => assertEquals(response.status, Status.ServiceUnavailable))
    )
  }

  test("a proof that fails verification does not spend its jti") {
    val token = sign(dpopBoundClaims())
    val jti   = UUID.randomUUID().toString
    val good  = dpopProof("GET", accountsUri.renderString, token, jti = jti)
    // Same jti, wrong method: rejected by Nimbus before the store is touched,
    // so the legitimate proof carrying that jti still goes through.
    val forged = dpopProof("POST", accountsUri.renderString, token, jti = jti)
    node(Some(sharedStore())).use { httpApp =>
      for {
        bad <- httpApp.run(dpopRequest(token, forged))
        _   <- assertDpopRejected(bad)
        ok  <- httpApp.run(dpopRequest(token, good))
      } yield assertEquals(ok.status, Status.Ok)
    }
  }

}
