package auth
package revocation

import cats.effect.IO

import auth.revocation.TokenDenylist
import munit.CatsEffectSuite

class TokenDenylistSpec extends CatsEffectSuite {

  test("none never reports a token as revoked") {
    val tokenDenylist = TokenDenylist.none[IO]
    for {
      known     <- tokenDenylist.isRevoked("jti-abc")
      empty     <- tokenDenylist.isRevoked("")
      unrelated <- tokenDenylist.isRevoked("some-other-jti")
    } yield {
      assertEquals(known, false)
      assertEquals(empty, false)
      assertEquals(unrelated, false)
    }
  }
}
