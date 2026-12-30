package auth
package revocation

import java.nio.charset.StandardCharsets
import java.text.ParseException
import java.util.Base64

import com.nimbusds.jose.util.JSONObjectUtils

/**
  * What the authorization server said about a token (RFC 7662).
  */
enum IntrospectionResult derives CanEqual {

  case Active
  case Inactive

  /**
    * No answer that can be trusted; the request fails closed.
    */
  case Unavailable

}

/**
  * How this service proves who it is at the introspection endpoint. RFC 7662 requires it, or anyone
  * could use the endpoint to test tokens.
  */
enum IntrospectionClient {

  case Secret(clientId: String, secret: String)
  case SignedAssertion(clientId: String, privateKeyJwt: PrivateKeyJwt)

  def clientId: String

  // Never prints the secret.
  override def toString: String = s"IntrospectionClient($clientId)"

}

/**
  * The introspection request and the reading of its answer, without any HTTP library; both services
  * send exactly this.
  *
  * @param responseVerifier
  *   ask for a signed answer (RFC 9701) and trust no other
  */
final class IntrospectionExchange(
    introspectionClient: IntrospectionClient,
    responseVerifier: Option[IntrospectionResponseVerifier]
) {

  /**
    * The form fields to POST. New for each request: a client assertion is used once.
    */
  def form(token: String): List[(String, String)] = {
    // The hint (RFC 7662 §2.1) spares the server a search through its token types.
    val tokenFields = List("token" -> token, "token_type_hint" -> "access_token")
    introspectionClient match {
      case IntrospectionClient.Secret(_, _)                      => tokenFields
      case IntrospectionClient.SignedAssertion(clientId, signer) =>
        tokenFields ++ signer.formFields(clientId)
    }
  }

  val headers: List[(String, String)] = {
    val authorization = introspectionClient match {
      case IntrospectionClient.Secret(clientId, secret) =>
        val credentials = s"$clientId:$secret".getBytes(StandardCharsets.UTF_8)
        List("Authorization" -> s"Basic ${Base64.getEncoder.encodeToString(credentials)}")
      case IntrospectionClient.SignedAssertion(_, _) => Nil
    }
    val accept =
      if (responseVerifier.isDefined) IntrospectionResponseVerifier.MediaType
      else "application/json"
    ("Accept" -> accept) :: authorization
  }

  /**
    * May fetch the server's signing keys, so run it where blocking is allowed.
    */
  def readResponse(status: Int, body: String): IntrospectionResult =
    if (status < 200 || status > 299) IntrospectionResult.Unavailable
    else {
      val active = responseVerifier match {
        // Plain JSON from a server that ignored `Accept` isn't trusted.
        case Some(verifier) => verifier.verify(body, introspectionClient.clientId)
        case None           => readPlainResponse(body)
      }
      active match {
        case Some(true)  => IntrospectionResult.Active
        case Some(false) => IntrospectionResult.Inactive
        case None        => IntrospectionResult.Unavailable
      }
    }

  // An answer without a boolean `active` doesn't say the token is active.
  private def readPlainResponse(body: String): Option[Boolean] =
    try
      Some(JSONObjectUtils.parse(body).get("active") match {
        case active: java.lang.Boolean => active.booleanValue
        case _                         => false
      })
    catch { case _: ParseException => None }

}
