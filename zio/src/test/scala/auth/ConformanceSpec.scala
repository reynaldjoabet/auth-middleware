package auth

import zio.{Chunk, Task, ZIO}
import zio.http.{handler, withContext, Header, Headers, Method, Request, Response, Routes, URL}
import zio.test.*
import zio.test.Assertion.equalTo

/**
  * The shared [[Conformance]] suite against this service's zio-http middleware. The http4s service
  * runs the same cases against its own; passing both means the two make the same decisions.
  */
object ConformanceSpec extends ZIOSpecDefault {

  import TestTokens.*

  private val events = new AuthEvents()

  private def app(state: Conformance.Denylist): Routes[Any, Response] = {
    val denylist: TokenDenylist =
      tokenId => ZIO.suspend(ZIO.fromEither(Conformance.isRevoked(state, tokenId)))
    Routes(
      Method.GET / "me" -> handler((_: Request) =>
        withContext((ctx: AuthContext) => Response.text(Conformance.body(ctx)))
      )
    ) @@ AccessTokenAuth.aspect(
      new AccessTokenValidator(config, keySource, denylist, events),
      events,
      realm = Conformance.Realm
    )
  }

  private def seen(c: Conformance.Case): Task[Conformance.Seen] =
    for {
      url    <- ZIO.fromEither(URL.decode(c.target))
      request = Request
                  .get(url)
                  .addHeaders(Headers(c.authorization.map(v => Header.Custom("Authorization", v))*))
      response <- ZIO.scoped(app(c.denylist).runZIO(request))
      body     <- response.body.asString
    } yield Conformance.Seen(
      response.status.code,
      Conformance.Compared
        .flatMap(name => response.headers.rawHeaders(name).headOption.map(name -> _))
        .toMap,
      body
    )

  def spec = suite("Conformance")(
    Chunk.fromIterable(Conformance.cases).map { c =>
      test(c.name)(seen(c).map(answer => assert(answer)(equalTo(Conformance.expected(c)))))
    }
  )

}
