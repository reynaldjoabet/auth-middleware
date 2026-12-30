package auth
package dpop

import java.util.concurrent.TimeoutException

import zio.{durationInt, Ref, Task, UIO, ZIO}
import zio.http.{handler, withContext, Headers, Method, Request, Response, Routes}
import zio.test.*

/**
  * What the shared conformance cases can't show: single-use nonces, their store failing, and time
  * passing.
  */
object DpopNonceValidatorSpec extends ZIOSpecDefault {

  import TestTokens.*

  private final class InMemoryNonces(minted: Ref[Set[String]]) extends DpopNonceStore {

    def createNonce: Task[DpopNonce] =
      ZIO.succeed(new com.nimbusds.openid.connect.sdk.Nonce().getValue).flatMap { value =>
        minted.update(_ + value).as(DpopNonce.assume(value))
      }

    def consume(presented: String): Task[Boolean] =
      minted.modify(known => (known.contains(presented), known - presented))

  }

  private val unavailable: DpopNonceStore = new DpopNonceStore {
    def createNonce: Task[DpopNonce]              = ZIO.fail(new TimeoutException("stalled"))
    def consume(presented: String): Task[Boolean] = ZIO.fail(new TimeoutException("stalled"))
  }

  private def routes(dpopNonceValidator: DpopNonceValidator): UIO[Routes[Any, Response]] = {
    val authEvents = new AuthEvents()
    for {
      dpopJtiStore <- DpopJtiStore.inMemory
      dpop         <- DpopVerifier.make(DpopConfig(), dpopJtiStore, Some(dpopNonceValidator), authEvents)
    } yield new AccessTokenAuth(
      new AccessTokenValidator(config, keySource, TokenDenylist.none, authEvents),
      authEvents,
      dpop = Some(dpop)
    ).middleware(
      Routes(
        Method.GET / "me" -> handler((_: Request) =>
          withContext((context: AuthContext) => Response.text(s"sub=${context.subject}"))
        )
      )
    )
  }

  private val token = sign(dpopBoundClaims())

  private def call(app: Routes[Any, Response], nonce: Option[String]): Task[Response] =
    ZIO.scoped(
      app.runZIO(
        Request
          .get("/me")
          .addHeaders(
            Headers(
              "Host"          -> "api.test.example",
              "Authorization" -> s"DPoP $token",
              "DPoP"          -> dpopProof("GET", "https://api.test.example/me", token, nonce = nonce)
            )
          )
      )
    )

  private def nonceOf(response: Response): Option[String] =
    response.headers.rawHeaders("DPoP-Nonce").headOption

  def spec = suite("DpopNonceValidator")(
    test("single use: the nonce of one answer pays for the next request, once") {
      for {
        app <- Ref
                 .make(Set.empty[String])
                 .flatMap(minted => routes(DpopNonceValidator.fromStore(InMemoryNonces(minted))))
        challenge <- call(app, None)
        first     <- call(app, nonceOf(challenge))
        next      <- call(app, nonceOf(first))
        again     <- call(app, nonceOf(first))
      } yield assertTrue(
        challenge.status.code == 401,
        first.status.code == 200,
        next.status.code == 200,
        again.status.code == 401,
        nonceOf(again).isDefined
      )
    },
    test("a nonce store that can't answer fails the request closed") {
      for {
        app      <- routes(DpopNonceValidator.fromStore(unavailable))
        answered <- call(app, Some("any"))
      } yield assertTrue(answered.status.code == 503, nonceOf(answered).isEmpty)
    },
    test("an accepted request is still answered when its next nonce can't be made") {
      val acceptsOnly = new DpopNonceValidator {
        def createNonce: Task[DpopNonce]                                          = ZIO.fail(new TimeoutException("stalled"))
        def validateNonce(presented: Option[String]): Task[NonceValidationResult] =
          ZIO.succeed(NonceValidationResult.Valid)
        def nextNonce(presented: Option[String]): Task[Option[DpopNonce]] = createNonce.asSome
      }
      for {
        app      <- routes(acceptsOnly)
        answered <- call(app, Some("any"))
      } yield assertTrue(answered.status.code == 200, nonceOf(answered).isEmpty)
    },
    test("stateless: valid until the lifetime has passed, on any node with the key") {
      val key                   = StatelessNonces.randomKey()
      val oneDpopNonceValidator =
        DpopNonceValidator.stateless(new StatelessNonces(key, lifetime = FiveMinutes))
      val otherDpopNonceValidator = DpopNonceValidator.stateless(
        new StatelessNonces(StatelessNonces.randomKey(), List(key), lifetime = FiveMinutes)
      )
      for {
        nonce <- oneDpopNonceValidator.createNonce.map(generatedNonce =>
                   Some(generatedNonce.value: String)
                 )
        _    <- TestClock.adjust(5.minutes)
        last <- otherDpopNonceValidator.validateNonce(nonce)
        _    <- TestClock.adjust(1.second)
        late <- otherDpopNonceValidator.validateNonce(nonce)
      } yield assertTrue(
        last == NonceValidationResult.Valid,
        late == NonceValidationResult.Invalid
      )
    },
    test("stateless: an active client gets a new nonce from half the lifetime, and no challenge") {
      val dpopNonceValidator = DpopNonceValidator.stateless(
        new StatelessNonces(StatelessNonces.randomKey(), lifetime = FiveMinutes)
      )
      for {
        // The proofs are dated with the system clock, so only the nonce ages here.
        app   <- routes(dpopNonceValidator)
        nonce <-
          dpopNonceValidator.createNonce.map(generatedNonce => Some(generatedNonce.value: String))
        _       <- TestClock.adjust(149.seconds)
        before  <- call(app, nonce)
        _       <- TestClock.adjust(1.second)
        half    <- call(app, nonce)
        _       <- TestClock.adjust(151.seconds)
        renewed <- call(app, nonceOf(half))
        expired <- call(app, nonce)
      } yield assertTrue(
        before.status.code == 200,
        nonceOf(before).isEmpty,
        half.status.code == 200,
        nonceOf(half).isDefined,
        renewed.status.code == 200,
        expired.status.code == 401,
        nonceOf(expired).isDefined
      )
    }
  )

  private lazy val FiveMinutes = scala.concurrent.duration.FiniteDuration(5, "minutes")

}
