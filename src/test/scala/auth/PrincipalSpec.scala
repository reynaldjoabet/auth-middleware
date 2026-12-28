package auth

import java.util.Date

import com.nimbusds.jwt.JWTClaimsSet
import munit.FunSuite

/**
  * Covers claim extraction that the action pipeline relies on (scopes, amr, cnf.jkt).
  */
class PrincipalSpec extends FunSuite {

  private def base(): JWTClaimsSet.Builder =
    new JWTClaimsSet.Builder()
      .subject("user-123")
      .claim("client_id", "mobile-app")
      .issueTime(new Date())
      .expirationTime(new Date(System.currentTimeMillis() + 60000))

  test("parses space-delimited scopes") {
    val principal = Principal.from(
      base().claim("scope", "accounts:read payments:write").build()
    )
    assert(principal.hasScope("accounts:read"))
    assert(principal.hasScope("payments:write"))
    assert(!principal.hasScope("admin"))
  }

  test("parses amr as a string list") {
    val principal = Principal.from(
      base().claim("amr", java.util.List.of("pwd", "webauthn")).build()
    )
    assert(principal.amr.contains("webauthn"))
    assert(principal.amr.contains("pwd"))
  }

  test("extracts cnf.jkt for a DPoP-bound token") {
    val principal = Principal.from(
      base().claim("cnf", java.util.Map.of("jkt", "Gpzr...thumb")).build()
    )
    assertEquals(principal.cnfJkt, "Gpzr...thumb")
  }

  test("cnfJkt is null for a plain bearer token") {
    val principal = Principal.from(base().claim("scope", "accounts:read").build())
    assertEquals(principal.cnfJkt, null)
    assert(principal.amr.isEmpty)
    assertEquals(principal.subject, "user-123")
    assertEquals(principal.clientId, "mobile-app")
  }

}
