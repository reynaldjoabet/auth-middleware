package app.http

import zio.{Duration, Scope, ZIO}
import zio.http.{Client, Response, Routes, Server, URL}

/**
  * A real HTTP server on a free port, standing in for another system.
  */
object TestServer {

  /**
    * The server's base URL.
    */
  def start(routes: Routes[Any, Response]): ZIO[Scope, Throwable, URL] =
    for {
      server <- Server.defaultWith(_.onAnyOpenPort).build
      port   <- Server.install(routes).provideEnvironment(server)
      url    <- ZIO.fromEither(URL.decode(s"http://127.0.0.1:$port"))
    } yield url

  def client(timeout: Duration, maxResponseBytes: Int): ZIO[Scope, Throwable, CommonHttpClient] =
    CommonHttpClient.verifyingClient.build
      .map(built => CommonHttpClient(built.get[Client], timeout, maxResponseBytes))

}
