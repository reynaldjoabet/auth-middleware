package app.http

import java.net.{ConnectException, URI}
import java.net.http.{HttpClient, HttpRequest, HttpResponse}

import auth.*
import zio.*
import zio.http.Server
import zio.test.*

/**
  * Shutdown against a real server: the time passes on the test clock, the connections are real.
  */
object ReadinessDrainSpec extends ZIOSpecDefault {

  private val http = HttpClient.newHttpClient()

  private def get(port: Int, path: String, token: Option[String] = None): Task[(Int, String)] =
    ZIO.attemptBlocking {
      val request = HttpRequest.newBuilder(URI.create(s"http://127.0.0.1:$port$path"))
      token.foreach(value => request.header("Authorization", s"Bearer $value"))
      val response = http.send(request.build(), HttpResponse.BodyHandlers.ofString())
      (response.statusCode, response.body)
    }

  private val authentication = {
    val authEvents = new AuthEvents()
    new AccessTokenAuth(
      new AccessTokenValidator(
        TestTokens.config,
        TestTokens.keySource,
        TokenDenylist.none,
        authEvents
      ),
      authEvents
    )
  }

  /**
    * The service's own routes on a free port, drained for 5 seconds.
    */
  private def start(httpSettings: HttpSettings): Task[(Int, Fiber[Throwable, Nothing])] =
    for {
      listening <- Promise.make[Nothing, Int]
      serving   <- (ZIO.serviceWithZIO[Server](_.port).flatMap(listening.succeed).forkDaemon *>
                   ReadinessDrain.serve(5.seconds)(draining =>
                     HttpApi.routes(authentication, httpSettings, draining = draining)
                   ))
                   .provide(Server.defaultWith(_.onAnyOpenPort))
                   .fork
      port <- listening.await
    } yield (port, serving)

  def spec = suite("ReadinessDrain")(
    test("on shutdown only /ready fails, for the whole delay; then connections are refused") {
      val token = TestTokens.sign(TestTokens.claims())
      for {
        httpSettings    <- ServiceConfigSpec.shipped().map(_.http)
        (port, serving) <- start(httpSettings)
        before          <- get(port, "/ready").repeatUntil(_._1 != 404)
        stopping        <- serving.interrupt.fork
        draining        <- get(port, "/ready").repeatUntil(_._1 != 200)
        health          <- get(port, "/health")
        protectedRoute  <- get(port, "/me", Some(token))
        _               <- TestClock.adjust(4.seconds)
        late            <- get(port, "/me", Some(token))
        stoppedEarly    <- stopping.poll
        _               <- TestClock.adjust(1.second)
        _               <- stopping.join
        after           <- get(port, "/health").either
      } yield assertTrue(
        before == (200, "ready"),
        draining == (503, "shutting down"),
        health._1 == 200,
        protectedRoute._1 == 200,
        late._1 == 200,
        stoppedEarly.isEmpty,
        after.left.toOption.exists {
          case _: ConnectException => true
          case _                   => false
        }
      )
    }
  ) @@ TestAspect.timeout(60.seconds)

}
