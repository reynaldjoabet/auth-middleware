package auth
package revocation

import cats.effect.IO

import auth.revocation.TokenDenylist
import munit.CatsEffectSuite

class TokenDenylistSpec extends CatsEffectSuite {

  test("none never reports a token as revoked") {
    val denylist = TokenDenylist.none[IO]
    for {
      known     <- denylist.isRevoked("jti-abc")
      empty     <- denylist.isRevoked("")
      unrelated <- denylist.isRevoked("some-other-jti")
    } yield {
      assertEquals(known, false)
      assertEquals(empty, false)
      assertEquals(unrelated, false)
    }
  }
}
