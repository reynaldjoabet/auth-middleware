package app.infra.kafka

import java.time.Instant

import scala.concurrent.duration.*

import auth.{KafkaInvalidationSettings, LogContext}
import auth.revocation.{InvalidationCodec, InvalidationStore}
import org.apache.kafka.clients.consumer.ConsumerRecord
import org.apache.kafka.common.TopicPartition
import zio.{Clock, Duration as ZDuration, Promise, Ref, Scope, Task, UIO, ZIO}
import zio.kafka.consumer.{Consumer, ConsumerSettings, Subscription}
import zio.kafka.consumer.Consumer.{OffsetEpoch, OffsetRetrieval}
import zio.kafka.serde.Serde

/**
  * Follows the token service's invalidation topic and keeps this node's [[InvalidationStore]]
  * current, with zio-kafka. The same design as the http4s service's object of this name:
  *
  *   - '''Every node reads every partition.''' A consumer group would give each node only its share
  *     of the invalidations, so there is no group and nothing is committed.
  *   - '''Catching up on start.''' The topic is replayed from `max-token-lifetime` (plus a margin)
  *     ago; anything older revokes only tokens that have expired. Until then the store fails
  *     revocation checks closed and `/ready` reports not ready.
  *   - '''Knowing it is current.''' Every `freshness-check-interval` the node notes the time and
  *     the topic's end offsets. Once everything up to those offsets is applied, the store is
  *     current as of that time. Without that for `max-staleness`, it fails checks closed.
  *   - '''Failures.''' A failed consumer is rebuilt after `retry-backoff` and replays the same
  *     window; applying an invalidation twice changes nothing. A record that isn't a valid
  *     invalidation is logged and skipped: it can never become valid, and stopping on it would stop
  *     every revocation behind it.
  */
object KafkaInvalidations {

  /**
    * Pads the replay window, for clock skew between the token service and the broker.
    */
  private val ReplayMargin = 5.minutes

  /**
    * The store, followed in the background until the scope closes.
    */
  def scoped(
      kafkaInvalidationSettings: KafkaInvalidationSettings
  ): ZIO[Scope, Nothing, InvalidationStore] =
    InvalidationStore
      .make(kafkaInvalidationSettings.maxTokenLifetime, kafkaInvalidationSettings.maxStaleness)
      .tap(store => follow(store, kafkaInvalidationSettings).forkScoped)

  private def follow(
      invalidationStore: InvalidationStore,
      kafkaInvalidationSettings: KafkaInvalidationSettings
  ): UIO[Nothing] =
    (ZIO
      .scoped(consume(invalidationStore, kafkaInvalidationSettings))
      .catchAllCause(cause =>
        ZIO.logWarningCause("The invalidation consumer failed, connecting again", cause) @@
          LogContext.details(
            "topic"   -> kafkaInvalidationSettings.topic,
            "retryIn" -> kafkaInvalidationSettings.retryBackoff
          )
      ) *> ZIO.sleep(ZDuration.fromScala(kafkaInvalidationSettings.retryBackoff))).forever

  private def consumerSettings(
      kafkaInvalidationSettings: KafkaInvalidationSettings,
      startOffsets: Task[Map[TopicPartition, Long]]
  ): ConsumerSettings =
    ConsumerSettings(kafkaInvalidationSettings.servers)
      .withProperties(kafkaInvalidationSettings.properties.view.mapValues(_.stringValue).toMap)
      .withClientId("auth-middleware-zio-invalidations")
      // A mistyped topic name must not quietly create an empty topic that this
      // node would then follow, report ready on, and never see a revocation in.
      .withProperty("allow.auto.create.topics", "false")
      .withOffsetRetrieval(
        OffsetRetrieval.External(partitions =>
          startOffsets.map(_.collect {
            case (partition, offset) if partitions.contains(partition) =>
              partition -> OffsetEpoch(offset, None)
          })
        )
      )

  // Runs until it fails.
  private def consume(
      invalidationStore: InvalidationStore,
      kafkaInvalidationSettings: KafkaInvalidationSettings
  ): ZIO[Scope, Throwable, Unit] =
    for {
      started    <- Promise.make[Nothing, Map[TopicPartition, Long]]
      consumer   <- Consumer.make(consumerSettings(kafkaInvalidationSettings, started.await))
      limit       = ZDuration.fromScala(kafkaInvalidationSettings.maxStaleness)
      partitions <-
        consumer
          .partitionsFor(kafkaInvalidationSettings.topic, limit)
          .map(_.map(partition => new TopicPartition(partition.topic, partition.partition)).toSet)
      _ <-
        ZIO
          .fail(
            new IllegalStateException(s"topic ${kafkaInvalidationSettings.topic} has no partitions")
          )
          .when(partitions.isEmpty)
      now <- Clock.instant
      from = now.minusNanos((kafkaInvalidationSettings.maxTokenLifetime + ReplayMargin).toNanos)
      // The first record at or after `from`, or the end of a partition that has
      // none. The ends come first: a record published between the two lookups is
      // then at or after its partition's end, and is read.
      ends    <- consumer.endOffsets(partitions, limit)
      found   <- consumer.offsetsForTimes(partitions.map(_ -> from.toEpochMilli).toMap, limit)
      start    = ends ++ found.view.mapValues(_.offset)
      _       <- started.succeed(start)
      applied <- Ref.make(start)
      _       <- ZIO.logInfo("Following the invalidation topic") @@
             LogContext.details(
               "topic"      -> kafkaInvalidationSettings.topic,
               "partitions" -> partitions.size,
               "from"       -> from
             )
      reading = consumer
                  .plainStream(
                    Subscription.manual(
                      partitions.toSeq.map(partition => (partition.topic, partition.partition))*
                    ),
                    Serde.byteArray.asOption,
                    Serde.string.asOption
                  )
                  .runForeach { committable =>
                    val record = committable.record
                    recordInvalidation(invalidationStore, record) *> applied.update(
                      _.updated(
                        new TopicPartition(record.topic, record.partition),
                        record.offset + 1
                      )
                    )
                  }
      confirming = markFreshWhenCaughtUp(
                     invalidationStore,
                     applied,
                     consumer.endOffsets(partitions, limit),
                     kafkaInvalidationSettings
                   )
      _ <- reading.raceFirst(confirming)
    } yield ()

  private def recordInvalidation(
      invalidationStore: InvalidationStore,
      record: ConsumerRecord[?, Option[String]]
  ): UIO[Unit] =
    // None is a tombstone: compaction clearing a key. Nothing to apply.
    ZIO.foreachDiscard(record.value)(json =>
      InvalidationCodec.decode(json) match {
        case Right(invalidation) => invalidationStore.record(invalidation)
        case Left(problem)       =>
          ZIO.logError("Skipping a record that is not a token invalidation") @@
            LogContext.details(
              "topic"     -> record.topic,
              "partition" -> record.partition,
              "offset"    -> record.offset,
              "problem"   -> problem
            )
      }
    )

  /**
    * Every `freshness-check-interval`: if everything up to the end offsets seen last time has been
    * applied, the store is current as of that time.
    */
  private def markFreshWhenCaughtUp(
      invalidationStore: InvalidationStore,
      applied: Ref[Map[TopicPartition, Long]],
      endOffsets: Task[Map[TopicPartition, Long]],
      kafkaInvalidationSettings: KafkaInvalidationSettings
  ): Task[Unit] = {
    // The time first: every record acknowledged before it is below these ends.
    val snapshot: Task[(Instant, Map[TopicPartition, Long])] = Clock.instant.zip(endOffsets)
    snapshot.flatMap(first =>
      ZIO
        .iterate(first)(_ => true) { (asOf, ends) =>
          for {
            _    <- ZIO.sleep(ZDuration.fromScala(kafkaInvalidationSettings.freshnessCheckInterval))
            done <- applied.get
            _    <- invalidationStore
                   .markFresh(asOf)
                   .when(ends.forall((partition, end) => done.getOrElse(partition, 0L) >= end))
            next <- snapshot
          } yield next
        }
        .unit
    )
  }

}
