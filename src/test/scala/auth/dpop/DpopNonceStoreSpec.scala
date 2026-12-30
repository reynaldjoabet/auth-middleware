package auth
package dpop

import org.http4s.Status

/**
  * RFC 9449 §8-9 server-provided nonces backed by a [[dpop.DpopNonceStore]] (strictly single-use),
  * exercised through the middleware: the challenge/retry handshake, single-use consumption,
  * rejection of unknown nonces, and §8.2 rotation (a fresh `DPoP-Nonce` on every response to a DPoP
  * request).
  */
class DpopNonceStoreSpec extends DpopBaseSuite {

  import TestTokens.*

  test(
    "a proof with no nonce is challenged with use_dpop_nonce + a DPoP-Nonce"
  ) {
    val token = sign(dpopBoundClaims())
    appWithNonces.use { httpApp =>
      httpApp
        .run(
          dpopRequest(token, dpopProof("GET", accountsUri.renderString, token))
        )
        .map { response =>
          assertEquals(response.status, Status.Unauthorized)
          assert(
            challengeOf(response).contains("""error="use_dpop_nonce""""),
            challengeOf(response)
          )
          assert(nonceOf(response).nonEmpty, "no DPoP-Nonce header issued")
        }
    }
  }

  test("retrying with the issued nonce succeeds") {
    val token = sign(dpopBoundClaims())
    appWithNonces.use { app =>
      for {
        first <- app.run(
                   dpopRequest(token, dpopProof("GET", accountsUri.renderString, token))
                 )
        _       = assertEquals(first.status, Status.Unauthorized)
        nonce   = nonceOf(first)
        second <- app.run(
                    dpopRequest(
                      token,
                      dpopProof(
                        "GET",
                        accountsUri.renderString,
                        token,
                        nonce = Some(nonce)
                      )
                    )
                  )
      } yield assertEquals(second.status, Status.Ok)
    }
  }

  test("a nonce is single-use — replay is re-challenged") {
    val token = sign(dpopBoundClaims())
    appWithNonces.use { app =>
      for {
        first <- app.run(
                   dpopRequest(token, dpopProof("GET", accountsUri.renderString, token))
                 )
        nonce = nonceOf(first)
        // Distinct jti each time, so only the consumed nonce differs.
        ok <- app.run(
                dpopRequest(
                  token,
                  dpopProof(
                    "GET",
                    accountsUri.renderString,
                    token,
                    nonce = Some(nonce)
                  )
                )
              )
        _      = assertEquals(ok.status, Status.Ok)
        again <- app.run(
                   dpopRequest(
                     token,
                     dpopProof(
                       "GET",
                       accountsUri.renderString,
                       token,
                       nonce = Some(nonce)
                     )
                   )
                 )
        _ = assertEquals(again.status, Status.Unauthorized)
      } yield assert(
        challengeOf(again).contains("""error="use_dpop_nonce""""),
        challengeOf(again)
      )
    }
  }

  test("an unknown nonce is re-challenged, not accepted") {
    val token = sign(dpopBoundClaims())
    appWithNonces.use { httpApp =>
      httpApp
        .run(
          dpopRequest(
            token,
            dpopProof(
              "GET",
              accountsUri.renderString,
              token,
              nonce = Some("anunknownnoncevalue")
            )
          )
        )
        .map { response =>
          assertEquals(response.status, Status.Unauthorized)
          assert(
            challengeOf(response).contains("""error="use_dpop_nonce""""),
            challengeOf(response)
          )
        }
    }
  }

  test(
    "rotation (RFC 9449 §8.2): a successful response carries a fresh DPoP-Nonce, keeping steady state at one round trip"
  ) {
    val token = sign(dpopBoundClaims())
    appWithNonces.use { app =>
      for {
        first <- app.run(
                   dpopRequest(token, dpopProof("GET", accountsUri.renderString, token))
                 )
        firstNonce     = nonceOf(first)
        firstAccepted <-
          app.run(
            dpopRequest(
              token,
              dpopProof("GET", accountsUri.renderString, token, nonce = Some(firstNonce))
            )
          )
        _           = assertEquals(firstAccepted.status, Status.Ok)
        secondNonce = nonceOf(firstAccepted)
        _           = assert(secondNonce.nonEmpty, "success response carried no DPoP-Nonce")
        _           = assertNotEquals(secondNonce, firstNonce, "rotation must mint a fresh nonce")
        // Steady state: the rotated nonce works directly — no 401 round trip.
        secondAccepted <-
          app.run(
            dpopRequest(
              token,
              dpopProof("GET", accountsUri.renderString, token, nonce = Some(secondNonce))
            )
          )
      } yield assertEquals(secondAccepted.status, Status.Ok)
    }
  }

  test(
    "recovery: a proof rejected after consuming its nonce still receives a fresh DPoP-Nonce, so one retry suffices"
  ) {
    val token = sign(dpopBoundClaims())
    appWithNonces.use { app =>
      for {
        first <- app.run(
                   dpopRequest(token, dpopProof("GET", accountsUri.renderString, token))
                 )
        firstNonce = nonceOf(first)
        // Valid nonce but wrong htu: the nonce is consumed, then Nimbus rejects.
        bad <- app.run(
                 dpopRequest(
                   token,
                   dpopProof(
                     "GET",
                     "https://evil.example/accounts",
                     token,
                     nonce = Some(firstNonce)
                   )
                 )
               )
        _ = assertEquals(bad.status, Status.Unauthorized)
        _ = assert(
              challengeOf(bad).contains("""error="invalid_dpop_proof""""),
              challengeOf(bad)
            )
        secondNonce = nonceOf(bad)
        _           = assert(
              secondNonce.nonEmpty,
              "failure response must carry a fresh DPoP-Nonce for recovery"
            )
        recovered <-
          app.run(
            dpopRequest(
              token,
              dpopProof("GET", accountsUri.renderString, token, nonce = Some(secondNonce))
            )
          )
      } yield assertEquals(recovered.status, Status.Ok)
    }
  }

  test("no DPoP-Nonce is minted for non-DPoP (Bearer) traffic") {
    val token = sign(claims())
    appWithNonces.use { httpApp =>
      httpApp.run(bearerRequest(token)).map { response =>
        assertEquals(response.status, Status.Ok)
        assertEquals(
          nonceOf(response),
          "",
          "Bearer response must not carry DPoP-Nonce"
        )
      }
    }
  }

}
