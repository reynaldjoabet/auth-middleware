package auth
package revocation

import java.time.temporal.ChronoUnit
import java.time.Instant

/**
  * The rule behind "every token this subject was issued before `t` is revoked".
  */
object SubjectCutoff {

  /**
    * Whether a token issued at `issuedAt` falls under the cut-off `before`.
    *
    * `iat` has whole-second precision, so a token issued in the same second as the cut-off cannot
    * be placed before or after it; it counts as revoked. At worst a token minted just after the
    * change is rejected once and the client fetches another. A token without `iat` is revoked too:
    * its age cannot be shown.
    */
  def covers(before: Instant, issuedAt: Option[Instant]): Boolean =
    issuedAt.forall(iat => !iat.isAfter(before.truncatedTo(ChronoUnit.SECONDS)))

}
