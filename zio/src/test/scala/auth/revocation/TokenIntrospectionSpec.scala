package auth
package revocation

import java.time.Instant
import java.util.Date

import scala.concurrent.duration.FiniteDuration

import app.http.TestServer
import com.nimbusds.jose.{JOSEObjectType, JWSAlgorithm, JWSHeader}
import com.nimbusds.jose.crypto.RSASSASigner
import com.nimbusds.jose.jwk.{Curve, RSAKey}
import com.nimbusds.jose.jwk.gen.ECKeyGenerator
import com.nimbusds.jwt.{JWTClaimsSet, SignedJWT}
import zio.*
import zio.http.{handler, Method, Request, Response, Routes, Status}
import zio.test.*

/**
  * Introspection over real connections to a stand-in for the authorization server.
  */
object TokenIntrospectionSpec extends ZIOSpecDefault {

  import TestTokens.*

  private val secret = IntrospectionClient.Secret("rs-client", "s3cret")

  private final case class Received(headers: Map[String, String], form: Map[String, String])

  /**
    * Answers with `answer` and records what it was asked.
    */
  private def introspection(
      answer: UIO[Response],
      introspectionClient: IntrospectionClient = secret,
      signed: Boolean = false,
      cacheTtl: FiniteDuration = FiniteDuration(1, "minutes"),
      timeout: Duration = 20.seconds
  ): ZIO[Scope, Throwable, (TokenIntrospection, Ref[List[Received]])] =
    for {
      received <- Ref.make(List.empty[Received])
      url      <- TestServer.start(
               Routes(Method.POST / "introspect" -> handler { (request: Request) =>
                 (for {
                   form  <- request.body.asURLEncodedForm
                   fields = form.map.toMap.collect { case (name, field) =>
                              name -> field.stringValue.getOrElse("")
                            }
                   headers = request.headers.map(header =>
                               header.headerName.toLowerCase -> header.renderedValue
                             )
                   _        <- received.update(Received(headers.toMap, fields) :: _)
                   response <- answer
                 } yield response).orDie
               })
             )
      httpClient         <- TestServer.client(timeout, 10_000)
      tokenIntrospection <- TokenIntrospection.make(
                              httpClient,
                              url / "introspect",
                              new IntrospectionExchange(
                                introspectionClient,
                                Option.when(signed)(
                                  IntrospectionResponseVerifier(issuer, Set(audience), keySource)
                                )
                              ),
                              cacheTtl
                            )
    } yield (tokenIntrospection, received)

  private val active   = ZIO.succeed(Response.json("""{"active":true}"""))
  private val inactive = ZIO.succeed(Response.json("""{"active":false}"""))

  private def answers(name: String, answer: UIO[Response], expected: IntrospectionResult) =
    test(name) {
      introspection(answer)
        .flatMap((tokenIntrospection, _) => tokenIntrospection.check("the-token"))
        .map(result => assertTrue(result == expected))
    }

  private def signedAnswer(
      key: RSAKey = signingKey,
      typ: String = "token-introspection+jwt",
      from: String = issuer,
      to: String = audience,
      at: Instant = Instant.now()
  ): UIO[Response] = ZIO.succeed {
    val jwt = new SignedJWT(
      new JWSHeader.Builder(JWSAlgorithm.RS256)
        .`type`(new JOSEObjectType(typ))
        .keyID(key.getKeyID)
        .build(),
      new JWTClaimsSet.Builder()
        .issuer(from)
        .audience(to)
        .issueTime(Date.from(at))
        .claim("token_introspection", java.util.Map.of("active", true))
        .build()
    )
    jwt.sign(new RSASSASigner(key))
    Response.text(jwt.serialize())
  }

  private def signed(name: String, answer: UIO[Response], expected: IntrospectionResult) =
    test(s"signed answer: $name") {
      introspection(answer, signed = true)
        .flatMap((tokenIntrospection, _) => tokenIntrospection.check("the-token"))
        .map(result => assertTrue(result == expected))
    }

  def spec = suite("TokenIntrospection")(
    answers("active", active, IntrospectionResult.Active),
    answers("inactive", inactive, IntrospectionResult.Inactive),
    answers(
      "no `active` in the answer",
      ZIO.succeed(Response.json("{}")),
      IntrospectionResult.Inactive
    ),
    answers(
      "`active` that isn't a boolean",
      ZIO.succeed(Response.json("""{"active":"true"}""")),
      IntrospectionResult.Inactive
    ),
    answers(
      "an error, even with a body that says active",
      active.map(_.status(Status.InternalServerError)),
      IntrospectionResult.Unavailable
    ),
    answers("not JSON", ZIO.succeed(Response.text("<html>")), IntrospectionResult.Unavailable),
    answers(
      "an answer that is too large",
      ZIO.succeed(Response.json(s"""{"active":true,"x":"${"a" * 10_000}"}""")),
      IntrospectionResult.Unavailable
    ),
    test("a server that doesn't answer in time is unavailable") {
      introspection(ZIO.never, timeout = 300.millis)
        .flatMap((tokenIntrospection, _) => tokenIntrospection.check("the-token"))
        .map(result => assertTrue(result == IntrospectionResult.Unavailable))
    },
    test("authenticates with the client secret and sends the token in the form") {
      for {
        (tokenIntrospection, received) <- introspection(active)
        _                              <- tokenIntrospection.check("the-token")
        firstReceived                  <- received.get.map(_.head)
      } yield assertTrue(
        // base64("rs-client:s3cret")
        firstReceived.headers.get("authorization").contains("Basic cnMtY2xpZW50OnMzY3JldA=="),
        firstReceived.form == Map("token" -> "the-token", "token_type_hint" -> "access_token")
      )
    },
    test("authenticates with a new signed assertion each time, and no secret") {
      val key = new ECKeyGenerator(Curve.P_256).keyID("rs-1").generate()
      for {
        (tokenIntrospection, received) <-
          introspection(
            active,
            IntrospectionClient.SignedAssertion("rs-client", PrivateKeyJwt(key, issuer))
          )
        _         <- tokenIntrospection.check("one")
        _         <- tokenIntrospection.check("two")
        requests  <- received.get
        assertions = requests.flatMap(_.form.get("client_assertion"))
      } yield assertTrue(
        assertions.toSet.size == 2,
        requests.forall(!_.headers.contains("authorization")),
        requests.forall(_.form.get("client_id").contains("rs-client"))
      )
    },
    test("an answer is reused; no answer is asked for again") {
      for {
        up                             <- Ref.make(false)
        (tokenIntrospection, received) <-
          introspection(
            up.getAndSet(true)
              .flatMap(if (_) active else ZIO.succeed(Response.internalServerError))
          )
        failed                    <- tokenIntrospection.check("t")
        firstIntrospectionResult  <- tokenIntrospection.check("t")
        secondIntrospectionResult <- tokenIntrospection.check("t")
        calls                     <- received.get
      } yield assertTrue(
        failed == IntrospectionResult.Unavailable,
        firstIntrospectionResult == IntrospectionResult.Active,
        secondIntrospectionResult == IntrospectionResult.Active,
        calls.size == 2
      )
    },
    test("many requests for one token at once share one call") {
      for {
        release                        <- Promise.make[Nothing, Unit]
        (tokenIntrospection, received) <- introspection(
                                            release.await *> active,
                                            cacheTtl = FiniteDuration(0, "seconds")
                                          )
        waiting <- ZIO.foreach(1 to 50)(_ => tokenIntrospection.check("t").fork)
        _       <- received.get.repeatUntil(_.nonEmpty)
        // All of them must be waiting before the answer comes.
        _ <- ZIO.foreach(waiting)(_.status.repeatUntil {
               case Fiber.Status.Suspended(_, _, _) => true
               case _                               => false
             })
        _                    <- release.succeed(())
        introspectionResults <- ZIO.foreach(waiting)(_.join)
        calls                <- received.get
      } yield assertTrue(
        introspectionResults.forall(_ == IntrospectionResult.Active),
        calls.size == 1
      )
    },
    test("when the request that makes the call is cancelled, the others are told") {
      for {
        (tokenIntrospection, received) <- introspection(ZIO.never)
        first                          <- tokenIntrospection.check("t").fork
        _                              <- received.get.repeatUntil(_.nonEmpty)
        second                         <- tokenIntrospection.check("t").fork
        _                              <- second.status.repeatUntil {
               case Fiber.Status.Suspended(_, _, _) => true
               case _                               => false
             }
        _                   <- first.interrupt
        introspectionResult <- second.join
      } yield assertTrue(introspectionResult == IntrospectionResult.Unavailable)
    },
    signed("valid", signedAnswer(), IntrospectionResult.Active),
    signed("plain JSON instead", active, IntrospectionResult.Unavailable),
    signed("another key", signedAnswer(key = rogueKey), IntrospectionResult.Unavailable),
    signed("another type", signedAnswer(typ = "JWT"), IntrospectionResult.Unavailable),
    signed(
      "another issuer",
      signedAnswer(from = "https://x.example"),
      IntrospectionResult.Unavailable
    ),
    signed("another audience", signedAnswer(to = "other"), IntrospectionResult.Unavailable),
    signed(
      "too old",
      signedAnswer(at = Instant.now().minusSeconds(3600)),
      IntrospectionResult.Unavailable
    ),
    suite("the validator")(
      List(
        IntrospectionResult.Active      -> None,
        IntrospectionResult.Inactive    -> Some(AuthError.InvalidToken.Revoked),
        IntrospectionResult.Unavailable -> Some(AuthError.ValidationUnavailable)
      ).map { (introspectionResult, authError) =>
        test(s"$introspectionResult: ${authError.fold("accepted")(outcomeCode)}") {
          new AccessTokenValidator(
            config,
            keySource,
            TokenDenylist.none,
            new AuthEvents(),
            Some(_ => ZIO.succeed(introspectionResult))
          ).validate(sign(claims())).map(answer => assertTrue(answer.left.toOption == authError))
        }
      }*
    )
  ) @@ TestAspect.withLiveClock

}
