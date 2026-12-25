package auth
package revocation

import java.time.Instant
import java.util as ju

import scala.util.Try

import com.nimbusds.jose.util.JSONObjectUtils

/**
  * The wire format of the invalidation topic: one JSON object per record, `type` first.
  *
  * {{{
  *   {"type":"token",   "jti":"ABC",  "expires_at":"2026-10-01T10:00:00Z"}
  *   {"type":"subject", "sub":"u-42", "issued_before":"2026-10-01T09:05:00Z", "reason":"roles-changed"}
  * }}}
  *
  * The record key is `jti:<jti>` or `sub:<subject>`: every invalidation of one token or one subject
  * lands on the same partition, in order, and a compacted topic keeps the latest of each.
  */
object InvalidationCodec {

  def keyOf(invalidation: TokenInvalidation): String =
    invalidation match {
      case TokenInvalidation.Token(jti, _)          => s"jti:$jti"
      case TokenInvalidation.Subject(subject, _, _) => s"sub:$subject"
    }

  def encode(invalidation: TokenInvalidation): String = {
    // Linked, so that `type` is written first.
    val fields = new ju.LinkedHashMap[String, Object]()
    invalidation match {
      case TokenInvalidation.Token(jti, expiresAt) =>
        fields.put("type", "token"): Unit
        fields.put("jti", jti): Unit
        fields.put("expires_at", expiresAt.toString): Unit
      case TokenInvalidation.Subject(subject, before, reason) =>
        fields.put("type", "subject"): Unit
        fields.put("sub", subject): Unit
        fields.put("issued_before", before.toString): Unit
        reason.foreach(text => fields.put("reason", text))
    }
    JSONObjectUtils.toJSONString(fields)
  }

  /**
    * `Left` says what is wrong, without repeating the record.
    */
  def decode(json: String): Either[String, TokenInvalidation] =
    for {
      fields <- Try(JSONObjectUtils.parse(json)).toEither.left.map(_ => "not a JSON object")
      kind   <- required(fields, "type")
      parsed <- kind match {
                  case "token" =>
                    for {
                      jti       <- required(fields, "jti")
                      expiresAt <- instant(fields, "expires_at")
                    } yield TokenInvalidation.Token(jti, expiresAt)
                  case "subject" =>
                    for {
                      subject <- required(fields, "sub")
                      before  <- instant(fields, "issued_before")
                      reason  <- optional(fields, "reason")
                    } yield TokenInvalidation.Subject(subject, before, reason)
                  case _ => Left("unknown invalidation type")
                }
    } yield parsed

  private def optional(
      fields: ju.Map[String, Object],
      name: String
  ): Either[String, Option[String]] =
    Try(Option(JSONObjectUtils.getString(fields, name))).toEither.left
      .map(_ => s"$name is not a string")

  private def required(fields: ju.Map[String, Object], name: String): Either[String, String] =
    optional(fields, name)
      .flatMap(_.filter(_.trim.nonEmpty).toRight(s"$name is missing or blank"))

  private def instant(fields: ju.Map[String, Object], name: String): Either[String, Instant] =
    required(fields, name)
      .flatMap(text => Try(Instant.parse(text)).toEither.left.map(_ => s"$name is not a time"))

}
