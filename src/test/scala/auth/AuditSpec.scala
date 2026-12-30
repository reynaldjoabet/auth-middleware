package auth

import cats.effect.IO

import auth.accesstoken.*
import auth.revocation.TokenDenylist
import munit.CatsEffectSuite

class AuditSpec extends CatsEffectSuite {

  import TestTokens.*

  private val validator =
    AccessTokenValidator.withKeySource[IO](
      config,
      keySource,
      AuthEvents.noop[IO],
      TokenDenylist.none[IO]
    )

  test("AuditAuthEvents records granted (with subject) and denied decisions") {
    for {
      pair        <- Audit.inMemory[IO]
      (sink, read) = pair
      events       = AuditAuthEvents[IO](sink, AuthEvents.noop[IO])
      context     <- validator
                   .validate(sign(claims()))
                   .map(_.fold(setupError => fail(s"setup: $setupError"), identity))
      _       <- events.authSucceeded(context)
      _       <- events.authFailed(AuthError.InvalidToken.Rejected, "detail")
      records <- read
    } yield {
      assertEquals(records.length, 2)
      assertEquals(records(0).decision, "granted")
      assertEquals(records(0).subject, Some("user-123"))
      assertEquals(records(0).clientId, Some("mobile-app"))
      assertEquals(records(1).decision, "denied:invalid_token")
      assertEquals(records(1).subject, None)
    }
  }

  test(
    "AuditAuthEvents records a nonce challenge as challenged, not denied"
  ) {
    for {
      pair        <- Audit.inMemory[IO]
      (sink, read) = pair
      events       = AuditAuthEvents[IO](sink, AuthEvents.noop[IO])
      _           <- events.challengeIssued(
             AuthError.UseDpopNonce(DpopNonce("nonce-abc123")),
             "detail"
           )
      records <- read
    } yield {
      assertEquals(records.length, 1)
      assertEquals(records(0).decision, "challenged:use_dpop_nonce")
    }
  }

  test("outcomeCode maps every AuthError variant to its stable code") {
    val cases: List[(AuthError, String)] = List(
      AuthError.MissingToken                            -> "missing_token",
      AuthError.InvalidRequest.TokenInQuery             -> "invalid_request",
      AuthError.InvalidToken.Rejected                   -> "invalid_token",
      AuthError.InvalidDpopProof.Missing                -> "invalid_dpop_proof",
      AuthError.UseDpopNonce(DpopNonce("nonce-abc123")) -> "use_dpop_nonce",
      AuthError.InsufficientScope(
        Set("payments:write")
      )                                                         -> "insufficient_scope",
      AuthError.InsufficientUserAuthentication(Seq.empty, None) ->
        "insufficient_user_authentication",
      AuthError.ValidationUnavailable -> "validation_unavailable"
    )
    cases.foreach { case (err, code) =>
      assertEquals(outcomeCode(err), code, s"for $err")
    }
  }

}
