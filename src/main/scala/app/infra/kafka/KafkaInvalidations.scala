package app.infra.kafka

import java.time.Instant

import scala.concurrent.duration.*

import cats.effect.{Async, Ref, Resource}
import cats.effect.syntax.spawn.*
import cats.syntax.all.*
import fs2.kafka.{AutoOffsetReset, ConsumerSettings, Deserializer, KafkaConsumer}
import fs2.Stream

import auth.revocation.{InvalidationCodec, InvalidationStore}
import app.config.KafkaInvalidationSettings
import org.apache.kafka.common.TopicPartition
import org.slf4j.LoggerFactory

/**
  * Follows the token service's invalidation topic and keeps this node's [[InvalidationStore]]
  * current.
  *
  * ==Every node reads every partition==
  *
  * A consumer group would split the partitions among the nodes, and each node would then see only
  * its share of the invalidations. So there is no group: the consumer assigns itself every
  * partition of the topic and commits nothing.
  *
  * ==Catching up on start==
  *
  * A node that has just started knows nothing, so it replays the topic from `max-token-lifetime`
  * (plus a margin) ago: anything older revokes only tokens that have expired anyway. Until it has
  * caught up, the store fails revocation checks closed and `/ready` reports not ready, so no
  * request is answered from a partial copy.
  *
  * ==Knowing it is current==
  *
  * Every `freshness-check-interval`, the node notes the time and the topic's end offsets. When it
  * has applied everything up to those offsets, it knows every invalidation published before that
  * time is in its copy, and marks the store fresh as of then. If that stops happening for
  * `max-staleness` (broker unreachable, consumer stuck), the store fails checks closed.
  *
  * ==Failures==
  *
  * If the consumer fails it is rebuilt after `retry-backoff` and replays the same window. Applying
  * an invalidation twice changes nothing. A record that isn't a valid invalidation is logged at
  * ERROR and skipped: it can never become valid, and stopping on it would stop every revocation
  * behind it.
  */
object KafkaInvalidations {

  private val log = LoggerFactory.getLogger(getClass)

  /**
    * Pads the replay window, for clock skew between the token service and the broker.
    */
  private val ReplayMargin = 5.minutes

  def resource[F[_]: Async](
      kafkaInvalidationSettings: KafkaInvalidationSettings
  ): Resource[F, InvalidationStore[F]] =
    for {
      invalidationStore <- Resource.eval(
                             InvalidationStore[F](
                               kafkaInvalidationSettings.maxTokenLifetime,
                               kafkaInvalidationSettings.maxStaleness
                             )
                           )
      _ <- follow(invalidationStore, kafkaInvalidationSettings).background
    } yield invalidationStore

  private def consumerSettings[F[_]: Async](
      kafkaInvalidationSettings: KafkaInvalidationSettings
  ): ConsumerSettings[F, Option[String], Option[String]] =
    ConsumerSettings(
      Deserializer.string[F].option,
      Deserializer.string[F].option
    ).withBootstrapServers(kafkaInvalidationSettings.bootstrapServers)
      // A mistyped topic name must not quietly create an empty topic that
      // this node would then follow, report ready on, and never see a
      // revocation in. Missing, it keeps the node not ready and retrying.
      .withProperty("allow.auto.create.topics", "false")
      .withProperties(kafkaInvalidationSettings.properties.view.mapValues(_.value).toMap)
      .withEnableAutoCommit(false)
      .withAutoOffsetReset(AutoOffsetReset.Earliest)
      .withClientId("auth-middleware-invalidations")

  // Runs until the resource is released, rebuilding the consumer after a failure.
  private def follow[F[_]: Async](
      invalidationStore: InvalidationStore[F],
      kafkaInvalidationSettings: KafkaInvalidationSettings
  ): F[Unit] =
    consume(invalidationStore, kafkaInvalidationSettings).handleErrorWith { error =>
      Async[F].delay(
        log.warn(
          s"Invalidation consumer for ${kafkaInvalidationSettings.topic} failed; reconnecting in ${kafkaInvalidationSettings.retryBackoff}",
          error
        )
      ) *> Async[F].sleep(kafkaInvalidationSettings.retryBackoff)
    }.foreverM

  private def consume[F[_]: Async](
      invalidationStore: InvalidationStore[F],
      kafkaInvalidationSettings: KafkaInvalidationSettings
  ): F[Unit] =
    KafkaConsumer.resource(consumerSettings[F](kafkaInvalidationSettings)).use { consumer =>
      for {
        partitions <-
          consumer
            .partitionsFor(kafkaInvalidationSettings.topic)
            .map(_.map(partition => new TopicPartition(partition.topic, partition.partition)).toSet)
        _ <-
          Async[F].raiseWhen(partitions.isEmpty)(
            new IllegalStateException(s"topic ${kafkaInvalidationSettings.topic} has no partitions")
          )
        _   <- consumer.assign(kafkaInvalidationSettings.topic)
        now <- Async[F].realTimeInstant
        from = now.minusNanos((kafkaInvalidationSettings.maxTokenLifetime + ReplayMargin).toNanos)
        // The first offset at or after `from` in each partition; a partition
        // with nothing that recent starts at its end. The ends come first: a
        // record published between the two lookups is then at or after its
        // partition's end, and is read rather than skipped.
        ends  <- consumer.endOffsets(partitions)
        found <- consumer.offsetsForTimes(partitions.map(_ -> from.toEpochMilli).toMap)
        _     <- partitions.toList.traverse_ { partition =>
               found.get(partition).flatten match {
                 case Some(offset) => consumer.seek(partition, offset.offset)
                 case None         => consumer.seek(partition, ends(partition))
               }
             }
        start <- partitions.toList
                   .traverse(partition => consumer.position(partition).tupleLeft(partition))
                   .map(_.toMap)
        applied <- Ref.of[F, Map[TopicPartition, Long]](start)
        _       <-
          Async[F].delay(
            log.info(
              s"Following ${kafkaInvalidationSettings.topic} (${partitions.size} partitions) from $from"
            )
          )
        _ <- consumer.records
               .evalMap { committable =>
                 val record = committable.record
                 recordInvalidation(
                   invalidationStore,
                   record.value,
                   record.topic,
                   record.partition,
                   record.offset
                 ) *>
                   applied.update(
                     _.updated(
                       new TopicPartition(record.topic, record.partition),
                       record.offset + 1
                     )
                   )
               }
               .concurrently(
                 markFreshWhenCaughtUp(
                   consumer,
                   partitions,
                   applied,
                   invalidationStore,
                   kafkaInvalidationSettings
                 )
               )
               .compile
               .drain
      } yield ()
    }

  private def recordInvalidation[F[_]: Async](
      invalidationStore: InvalidationStore[F],
      value: Option[String],
      topic: String,
      partition: Int,
      offset: Long
  ): F[Unit] =
    value match {
      // A tombstone: compaction clearing a key. Nothing to apply.
      case None       => Async[F].unit
      case Some(json) =>
        InvalidationCodec.decode(json) match {
          case Right(invalidation) => invalidationStore.record(invalidation)
          case Left(error)         =>
            Async[F].delay(
              log.error(
                s"Skipping $topic-$partition@$offset: not a token invalidation ($error)"
              )
            )
        }
    }

  /**
    * Every `freshness-check-interval`: if everything up to the end offsets seen last time has been
    * applied, the store is current as of that time.
    */
  private def markFreshWhenCaughtUp[F[_]: Async](
      consumer: KafkaConsumer[F, ?, ?],
      partitions: Set[TopicPartition],
      applied: Ref[F, Map[TopicPartition, Long]],
      invalidationStore: InvalidationStore[F],
      kafkaInvalidationSettings: KafkaInvalidationSettings
  ): Stream[F, Unit] = {
    val snapshot: F[(Instant, Map[TopicPartition, Long])] =
      // The time first: every record acknowledged before it is below these ends.
      (Async[F].realTimeInstant, consumer.endOffsets(partitions)).tupled

    Stream.eval(snapshot).flatMap { first =>
      Stream.unfoldEval(first) { case (asOf, ends) =>
        Async[F].sleep(kafkaInvalidationSettings.freshnessCheckInterval) *>
          applied.get.flatMap { done =>
            val caughtUp = ends.forall((partition, end) => done.getOrElse(partition, 0L) >= end)
            invalidationStore.markFresh(asOf).whenA(caughtUp)
          } *> snapshot.map(next => Some(((), next)))
      }
    }
  }

}
