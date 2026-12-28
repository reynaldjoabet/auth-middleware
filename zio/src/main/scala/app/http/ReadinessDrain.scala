package app.http

import auth.LogContext
import zio.*
import zio.http.{Response, Routes, Server}

/**
  * Stops a server without refusing requests. A load balancer goes on sending them until its next
  * health check, so on shutdown the node first only says that it isn't ready.
  */
object ReadinessDrain {

  /**
    * Serves until interrupted. Then `draining` turns true and everything is still answered for
    * `delay`; only after that does the interruption complete, and with it the release of the
    * [[Server]]. So the server's layer must be provided outside this effect.
    *
    * @param routes
    *   the routes, given the effect that tells whether the node is draining
    */
  def serve(delay: Duration)(
      routes: UIO[Boolean] => Routes[Any, Response]
  ): URIO[Server, Nothing] =
    Ref.make(false).flatMap { draining =>
      Server
        .serve(routes(draining.get))
        .onInterrupt(
          draining.set(true) *>
            (ZIO.logInfo("Shutdown requested: failing readiness, still serving") @@
              LogContext.details("drainDelay" -> delay.render)) *>
            ZIO.sleep(delay)
        )
    }

}
