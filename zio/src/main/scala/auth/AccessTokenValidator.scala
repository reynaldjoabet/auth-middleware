package auth

import auth.accesstoken.{AccessTokenConfig, TokenVerification}
import auth.revocation.{IntrospectionResult, SubjectCutoff, TokenIntrospection}
import com.github.benmanes.caffeine.cache.Cache
import com.nimbusds.jose.jwk.source.JWKSource
import com.nimbusds.jose.proc.SecurityContext
import zio.*

/**
  * RFC 9068 access-token validation on ZIO — the counterpart of the http4s service's
  * `auth.accesstoken.AccessTokenValidator`, running the same steps in the same order through the
  * shared [[auth.accesstoken.TokenVerification]] core:
  *
  *   1. reject oversized tokens
  *   1. verified-token cache lookup; on a miss, Nimbus verification (signature, `typ`, `iss`,
  *      `aud`, lifetime, required claims) and claims → [[AuthContext]], cached until `exp` or the
  *      TTL cap
  *   1. the revocation denylist on every request, failing closed (`503`) when it cannot answer
  *
  * With `introspection` (RFC 7662), the authorization server is asked last, and a missing answer
  * fails closed too.
  */
final class AccessTokenValidator(
    config: AccessTokenConfig,
    keySource: JWKSource[SecurityContext],
    denylist: TokenDenylist,
    events: AuthEvents,
    introspection: Option[TokenIntrospection] = None,
    telemetry: AuthTelemetry = AuthTelemetry.noop
) {

  private val processor = TokenVerification.processor(config, keySource)

  private val verified =
    TokenVerification.verifiedTokenCache(config, telemetry.verifiedTokenCacheStats)

  def validate(token: String): UIO[Either[AuthError, AuthContext]] =
    telemetry.measureValidation(decide(token))

  private def decide(token: String): UIO[Either[AuthError, AuthContext]] =
    if (token.length > config.maxTokenLength)
      reject(AuthError.InvalidToken.Oversized, s"token length ${token.length}")
    else
      verified match {
        case None        => verify(token, None)
        case Some(cache) =>
          ZIO.suspendSucceed {
            val key = TokenVerification.tokenKey(token)
            Option(cache.getIfPresent(key)) match {
              case Some(context) => checkDenylist(token, context)
              case None          => verify(token, Some((cache, key)))
            }
          }
      }

  // `attemptBlocking` because the key selector may fetch the JWKS over HTTP (a
  // cold cache or an unknown `kid`). Only cache misses get here.
  private def verify(
      token: String,
      remember: Option[(Cache[String, AuthContext], String)]
  ): UIO[Either[AuthError, AuthContext]] =
    ZIO
      .attemptBlocking(TokenVerification.verify(processor, token))
      .foldZIO(
        error =>
          TokenVerification.failureOf(error) match {
            case Some((err, detail)) => reject(err, detail)
            case None                => ZIO.die(error)
          },
        claims =>
          TokenVerification.contextOf(claims) match {
            case Left((err, detail)) => reject(err, detail)
            case Right(context)      =>
              ZIO.succeed(remember.foreach { case (cache, key) => cache.put(key, context) }) *>
                checkDenylist(token, context)
          }
      )

  // `jti` presence is governed by `config.requiredClaims`; keep "jti" there
  // (the default does) so tokens cannot dodge the denylist by omitting it.
  private def checkDenylist(
      token: String,
      context: AuthContext
  ): UIO[Either[AuthError, AuthContext]] =
    revocationOf(context).foldZIO(
      failure =>
        reject(
          AuthError.ValidationUnavailable,
          s"revocation store unavailable: ${failure.getMessage}"
        ),
      {
        case Some(detail) => reject(AuthError.InvalidToken.Revoked, detail)
        case None         => checkIntrospection(token, context)
      }
    )

  // Why the token is revoked, if it is: by its own `jti`, or because it was
  // issued before a cut-off for its subject.
  private def revocationOf(context: AuthContext): Task[Option[String]] = {
    val byTokenId = ZIO
      .foreach(Option(context.claims.getJWTID))(jti =>
        denylist.isRevoked(jti).map(Option.when(_)(s"jti $jti is denylisted"))
      )
      .map(_.flatten)
    val bySubject = ZIO
      .foreach(denylist.subjects)(_.revokedBefore(context.subject.value))
      .map(
        _.flatten
          .filter(SubjectCutoff.covers(_, context.issuedAt))
          .map(before => s"tokens of subject ${context.subject} issued before $before are revoked")
      )
    byTokenId.zipWith(bySubject)(_.orElse(_))
  }

  // Last, because it is the only step that can cost a network call.
  private def checkIntrospection(
      token: String,
      context: AuthContext
  ): UIO[Either[AuthError, AuthContext]] =
    introspection match {
      case None      => accept(context)
      case Some(ask) =>
        telemetry.measureIntrospection(ask.check(token)).flatMap {
          case IntrospectionResult.Active   => accept(context)
          case IntrospectionResult.Inactive =>
            reject(AuthError.InvalidToken.Revoked, "introspection reports token inactive")
          case IntrospectionResult.Unavailable =>
            reject(AuthError.ValidationUnavailable, "introspection endpoint unavailable")
        }
    }

  private def accept(context: AuthContext): UIO[Either[AuthError, AuthContext]] =
    events.authSucceeded(context).as(Right(context))

  private def reject(authError: AuthError, detail: String): UIO[Either[AuthError, AuthContext]] =
    events.authFailed(authError, Option(detail).getOrElse("")).as(Left(authError))

}
