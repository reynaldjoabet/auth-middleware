package auth
package dpop

import scala.concurrent.duration.FiniteDuration

import com.github.benmanes.caffeine.cache.{Caffeine, Expiry}

/**
  * The proofs one node has seen, in memory. Correct for a single node only, or where single-use
  * nonces from a shared store already stop a replay on another node.
  *
  * Entries expire after their own retention; there is deliberately no size bound, because evicting
  * a live entry early would reopen the replay window for that proof. Memory is bounded instead by
  * `request rate × retention` (~100 bytes per entry).
  */
final class UsedJtis {

  private val usedJtis = Caffeine
    .newBuilder()
    .expireAfter(new Expiry[String, java.lang.Long] {
      // The value is the retention in nanoseconds, so each entry carries its own.
      def expireAfterCreate(key: String, retention: java.lang.Long, now: Long): Long = retention
      def expireAfterUpdate(
          key: String,
          retention: java.lang.Long,
          now: Long,
          currentDuration: Long
      ): Long = currentDuration
      def expireAfterRead(
          key: String,
          retention: java.lang.Long,
          now: Long,
          currentDuration: Long
      ): Long = currentDuration
    })
    .build[String, java.lang.Long]()
    .asMap()

  /**
    * Atomic: `true` for the one call that spends `key`, `false` if it was already spent.
    */
  def markUsed(key: String, retention: FiniteDuration): Boolean =
    usedJtis.putIfAbsent(key, retention.toNanos) == null

}
