package auth

import auth.dpop.DpopVerifier
import auth.mtls.{ClientCertificates, Mtls}
import zio.*
import zio.http.*
import AccessTokenAuth.NonceHeader

/**
  * Access-token authentication for zio-http routes — the ZIO counterpart of the http4s service's
  * `AccessTokenAuth.middleware`. Routes wrapped with it read the authenticated principal with
  * `withContext((context: AuthContext) => …)`.
  *
  * What a request presents ([[CredentialExtraction]]), which check its token needs
  * ([[SenderConstraint]]) and what a refusal looks like ([[AuthChallenge]]) come from the shared
  * core, so a client gets the same status, headers and body from either service.
  *
  * @param dpop
  *   accepts the `DPoP` scheme and verifies its proofs (RFC 9449); without it a DPoP-bound token is
  *   refused
  * @param certificates
  *   supplies client certificates (RFC 8705); without it a certificate-bound token is refused
  * @param policy
  *   whether plain bearer tokens are accepted. A binding on a token is always enforced.
  */
final class AccessTokenAuth(
    validator: AccessTokenValidator,
    events: AuthEvents,
    realm: String = "api",
    policy: SenderConstraintPolicy = SenderConstraintPolicy.EnforceWhenBound,
    dpop: Option[DpopVerifier] = None,
    certificates: Option[ClientCertificates] = None
) {

  def middleware(routes: Routes[AuthContext, Response]): Routes[Any, Response] = {
    val secured = routes @@ aspect
    dpop
      .filter(_.nonces.isDefined)
      .fold(secured)(verifier => secured.transform(rotateNonce(verifier)))
  }

  private val aspect: HandlerAspect[Any, AuthContext] =
    HandlerAspect.interceptIncomingHandler(Handler.fromFunctionZIO[Request] { request =>
      authenticate(request).mapBoth(challenge, context => (request, context))
    })

  private def authenticate(request: Request): IO[AuthError, AuthContext] =
    CredentialExtraction.extract(
      tokenInQuery = request.url.queryParams.hasQueryParam("access_token"),
      authorization = authorization(request),
      dpopEnabled = dpop.isDefined
    ) match {
      case Left(error)            => refuse(error, "no usable credentials on request")
      case Right((scheme, token)) =>
        for {
          context <- validator.validate(token).absolve
          _       <- SenderConstraint.of(context, scheme, policy) match {
                 case SenderConstraint.Accepted               => ZIO.unit
                 case SenderConstraint.Refused(error, detail) => refuse(error, detail)
                 case SenderConstraint.Proof(jkt)             =>
                   // Without a verifier the DPoP scheme was already refused above.
                   dpop.fold(
                     refuse(
                       AuthError.InvalidToken.WrongScheme,
                       "DPoP scheme used but DPoP is not enabled"
                     )
                   )(_.verifyBinding(request, token, jkt))
                 case SenderConstraint.Certificate(x5tS256) =>
                   certificates
                     .toRight(Mtls.NoCertificateSource)
                     .flatMap(source => Mtls.verify(source.extract(request), x5tS256))
                     .fold(refuse(_, _), ZIO.succeed(_))
               }
        } yield context
    }

  /**
    * RFC 9449 §8.2: an answer to a DPoP request carries a new nonce when the client needs one for
    * its next request, so an active client is challenged only once. The request has already been
    * decided, so when no nonce can be made the answer goes out without one.
    */
  private def rotateNonce(
      verifier: DpopVerifier
  )(handler: Handler[Any, Response, Request, Response]): Handler[Any, Response, Request, Response] =
    Handler.scoped[Any](Handler.fromFunctionZIO[Request] { request =>
      def withNonce(response: Response): UIO[Response] =
        if (!usesDpop(request) || response.headers.rawHeaders(NonceHeader).nonEmpty)
          ZIO.succeed(response)
        else
          verifier
            .nextNonce(request)
            .foldZIO(
              error =>
                ZIO
                  .logWarningCause("No DPoP nonce for this answer", Cause.fail(error))
                  .as(response),
              nextDpopNonce =>
                ZIO.succeed(
                  nextDpopNonce
                    .fold(response)(nonce => response.addHeader(NonceHeader, nonce.value: String))
                )
            )
      handler(request).foldZIO(withNonce(_).flip, withNonce)
    })

  private def usesDpop(request: Request): Boolean =
    authorization(request).headOption
      .flatMap(CredentialExtraction.parseCredentials)
      .flatten
      .exists(_._1.equalsIgnoreCase("DPoP"))

  private def authorization(request: Request): List[String] =
    request.headers.rawHeaders("Authorization").toList

  private def refuse(authError: AuthError, detail: String): IO[AuthError, Nothing] =
    events.authFailed(authError, detail) *> ZIO.fail(authError)

  /**
    * The shared challenge for `authError`, as a zio-http response.
    */
  private def challenge(authError: AuthError): Response = {
    val rendered = AuthChallenge.of(authError, realm, dpop.map(_.advertisedAlgorithms))
    val headers  = Headers(rendered.headers.map { case (name, value) =>
      Header.Custom(name, value)
    }*)
    rendered.jsonBody match {
      case None       => Response(status = Status.fromInt(rendered.status), headers = headers)
      case Some(json) =>
        Response(
          status = Status.fromInt(rendered.status),
          headers = headers ++ Headers(Header.ContentType(MediaType.application.json)),
          body = Body.fromString(json)
        )
    }
  }

}

object AccessTokenAuth {

  private val NonceHeader = "DPoP-Nonce"

}
