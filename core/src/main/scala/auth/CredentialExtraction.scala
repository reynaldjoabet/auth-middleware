package auth

/**
  * Which access-token credential a request presents, independent of any HTTP library. Both services
  * (http4s and ZIO) call this, so they accept and reject exactly the same headers.
  *
  * The `Authorization` grammar is RFC 9110 §11.6.2 (`credentials = auth-scheme [ 1*SP ( token68 /
  * #auth-param ) ]`) as http4s-core implements it, ported rule for rule — including cats-parse's
  * commit semantics, where an alternative is only tried if the previous one failed without
  * consuming input. The http4s service's `AuthorizationFastPathSpec` checks this parser against
  * http4s's own on hand-picked and randomly generated headers.
  */
object CredentialExtraction {

  enum Scheme derives CanEqual {

    case Bearer
    case Dpop

  }

  /**
    * The presented credential.
    *
    * @param tokenInQuery
    *   whether the query string carries an `access_token` parameter. OAuth 2.1 / RFC 6750 §2.3:
    *   query-string tokens leak via logs, referrers and history, so they are rejected even when an
    *   `Authorization` header is also present.
    * @param authorization
    *   every `Authorization` header value on the request
    */
  def extract(
      tokenInQuery: Boolean,
      authorization: List[String],
      dpopEnabled: Boolean
  ): Either[AuthError, (Scheme, String)] =
    if (tokenInQuery) Left(AuthError.InvalidRequest.TokenInQuery)
    else
      authorization match {
        case _ :: _ :: _ => Left(AuthError.InvalidRequest.MultipleCredentials)
        case Nil         => Left(AuthError.MissingToken)
        case raw :: Nil  =>
          parseCredentials(raw) match {
            case Some(Some((scheme, token))) if scheme.equalsIgnoreCase("Bearer") =>
              Right((Scheme.Bearer, token))
            case Some(Some((scheme, token))) if dpopEnabled && scheme.equalsIgnoreCase("DPoP") =>
              Right((Scheme.Dpop, token))
            case Some(_) => Left(AuthError.InvalidToken.WrongScheme)
            case None    => Left(AuthError.MissingToken)
          }
      }

  /**
    * The credential in one raw `Authorization` value as `(scheme, token68)`; compare the scheme
    * case-insensitively.
    *
    *   - `None`: not a valid credentials value
    *   - `Some(None)`: a valid credentials value in auth-param form (`scheme k=v, …`)
    *   - `Some(Some((scheme, token)))`: a token68 credential
    */
  def parseCredentials(raw: String): Option[Option[(String, String)]] =
    parseToken68Credentials(raw) match {
      case found @ Some(_) => Some(found)
      case None            => new CredentialsParser(raw).credentials()
    }

  /**
    * `auth-scheme SP token68` — the common case, recognised with one scan. `None` when `raw` is not
    * exactly that shape; [[parseCredentials]] then runs the full grammar.
    *
    * Checks the two parts in place and copies them out only when both are valid: a JWT is about 850
    * characters, so a rejected header costs no allocation.
    */
  def parseToken68Credentials(raw: String): Option[(String, String)] = {
    val space = raw.indexOf(' ')
    if (space <= 0 || !isToken(raw, space) || !isToken68(raw, space + 1)) None
    else Some((raw.substring(0, space), raw.substring(space + 1)))
  }

  // Character classes as 128-entry tables: one array load per character, where a
  // chain of range comparisons costs several branches each. This scan runs over
  // every character of every access token, so it showed up in profiles (about 4%
  // of CPU at 30k requests/s) before the tables.
  private def table(chars: String): Array[Boolean] = {
    val table = new Array[Boolean](128)
    chars.foreach(character => table(character.toInt) = true)
    table
  }

  private val Alphanumeric = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

  // tchar (RFC 9110 §5.6.2)
  private val Tchar = table(Alphanumeric + "!#$%&'*+-.^_`|~")

  // token68 characters, before the trailing "="s (RFC 9110 §11.2)
  private val Token68 = table(Alphanumeric + "-._~+/")

  private def isTchar(character: Char): Boolean       = character < 128 && Tchar(character.toInt)
  private def isToken68Char(character: Char): Boolean = character < 128 && Token68(character.toInt)

  // `raw[0, end)` is a non-empty token
  private def isToken(raw: String, end: Int): Boolean = {
    var position = 0
    while (position < end && isTchar(raw.charAt(position))) position += 1
    position == end
  }

  // `raw[from, length)` is token68: 1*(…) *"="
  private def isToken68(raw: String, from: Int): Boolean = {
    val length   = raw.length
    var position = from
    while (position < length && isToken68Char(raw.charAt(position))) position += 1
    if (position == from) false
    else {
      while (position < length && raw.charAt(position) == '=') position += 1
      position == length
    }
  }

  /**
    * The full grammar over one value. Each rule returns the end position on success, or a
    * [[Failed]] recording whether input was consumed first — which, as in cats-parse, decides
    * whether an alternative may still be tried.
    */
  private final class CredentialsParser(headerValue: String) {

    private final case class Failed(consumed: Boolean)

    private type Result = Either[Failed, Int]

    private def charAt(position: Int): Int =
      if (position < headerValue.length) headerValue.charAt(position).toInt else -1

    // token = 1*tchar
    private def token(position: Int): Result = {
      var cursor = position
      while (cursor < headerValue.length && isTchar(headerValue.charAt(cursor))) cursor += 1
      if (cursor == position) Left(Failed(consumed = false)) else Right(cursor)
    }

    // OWS / BWS = *( SP / HTAB ) — never fails
    private def skipWhitespace(position: Int): Int = {
      var cursor = position
      while (
        cursor < headerValue.length && (headerValue
          .charAt(cursor) == ' ' || headerValue.charAt(cursor) == '\t')
      ) cursor += 1
      cursor
    }

    private def isObsText(character: Int): Boolean = character >= 0x80 && character <= 0xff

    private def isQdText(character: Int): Boolean =
      character == '\t' || character == ' ' || character == 0x21 || (character >= 0x23 && character <= 0x5b) || (character >= 0x5d && character <= 0x7e) ||
        isObsText(character)

    private def isQuotedPairChar(character: Int): Boolean =
      character == '\t' || character == ' ' || (character >= 0x21 && character <= 0x7e) || isObsText(
        character
      )

    // quoted-string = DQUOTE *( qdtext / quoted-pair ) DQUOTE
    private def quotedString(position: Int): Result =
      if (charAt(position) != '"') Left(Failed(consumed = false))
      else {
        var cursor       = position + 1
        var validEscapes = true
        var done         = false
        while (!done) {
          val character = charAt(cursor)
          if (isQdText(character)) cursor += 1
          else if (character == '\\')
            if (isQuotedPairChar(charAt(cursor + 1))) cursor += 2
            else { validEscapes = false; done = true }
          else done = true
        }
        if (validEscapes && charAt(cursor) == '"') Right(cursor + 1)
        else Left(Failed(consumed = true))
      }

    // auth-param = token BWS "=" BWS ( token / quoted-string ), under `.backtrack`:
    // any failure is reported as not having consumed input.
    private def authParam(position: Int): Result =
      token(position) match {
        case Left(_)          => Left(Failed(consumed = false))
        case Right(afterName) =>
          val equalsPosition = skipWhitespace(afterName)
          if (charAt(equalsPosition) != '=') Left(Failed(consumed = false))
          else {
            val valueStart = skipWhitespace(equalsPosition + 1)
            token(valueStart)
              .orElse(quotedString(valueStart))
              .left
              .map(_ => Failed(consumed = false))
          }
      }

    // #auth-param as headerRep1: *( "," OWS ) element *( OWS "," [ OWS element ] )
    private def authParams(position: Int): Result = {
      var cursor = position
      while (charAt(cursor) == ',') cursor = skipWhitespace(cursor + 1)
      val preludeConsumed = cursor > position
      authParam(cursor) match {
        case Left(_)    => Left(Failed(consumed = preludeConsumed))
        case Right(end) =>
          var parsedEnd       = end
          var parseFailure    = Option.empty[Failed]
          var continueParsing = true
          while (continueParsing) {
            val commaPosition = skipWhitespace(parsedEnd)
            if (charAt(commaPosition) != ',') {
              // item fails; it consumed input only if OWS matched something
              if (commaPosition > parsedEnd) parseFailure = Some(Failed(consumed = true))
              continueParsing = false
            } else {
              val nextParamStart = skipWhitespace(commaPosition + 1)
              authParam(nextParamStart) match {
                case Right(afterParam) => parsedEnd = afterParam
                case Left(_)           =>
                  // `( OWS element )?`: fine if OWS matched nothing, else a consumed failure
                  if (nextParamStart > commaPosition + 1) {
                    parseFailure = Some(Failed(consumed = true)); continueParsing = false
                  } else parsedEnd = commaPosition + 1
              }
            }
          }
          parseFailure.toLeft(parsedEnd)
      }
    }

    // token68 = 1*( ALPHA / DIGIT / "-" / "." / "_" / "~" / "+" / "/" ) *"="
    private def token68(position: Int): Result = {
      var cursor = position
      while (cursor < headerValue.length && isToken68Char(headerValue.charAt(cursor))) cursor += 1
      if (cursor == position) Left(Failed(consumed = false))
      else {
        while (charAt(cursor) == '=') cursor += 1
        Right(cursor)
      }
    }

    // credentials = auth-scheme SP ( #auth-param / token68 ), matching the whole value
    def credentials(): Option[Option[(String, String)]] =
      token(0) match {
        case Left(_)          => None
        case Right(schemeEnd) =>
          if (charAt(schemeEnd) != ' ') None
          else {
            val credentialsStart = schemeEnd + 1
            authParams(credentialsStart) match {
              case Right(end)                    => Option.when(end == headerValue.length)(None)
              case Left(Failed(consumed = true)) => None
              case Left(_)                       =>
                token68(credentialsStart) match {
                  case Right(end) if end == headerValue.length =>
                    Some(
                      Some(
                        (
                          headerValue.substring(0, schemeEnd),
                          headerValue.substring(credentialsStart, end)
                        )
                      )
                    )
                  case _ => None
                }
            }
          }
      }

  }

}
