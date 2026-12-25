package app.infra.kafka

import auth.revocation.{InvalidationCodec, TokenInvalidation}
import zio.{Scope, Task, ZIO}
import zio.kafka.producer.{Producer, ProducerSettings}
import zio.kafka.serde.Serde

/**
  * The publishing side, for the token service (or an admin tool) to emit invalidations in the wire
  * format [[KafkaInvalidations]] reads.
  *
  * [[publish]] returns once the broker has acknowledged the record on every in-sync replica
  * (`acks=all`, idempotent). Only then is the invalidation certain to reach every node, so
  * acknowledge a revocation to whoever asked for it after this returns, not before.
  */
final class InvalidationPublisher private (producer: Producer, topic: String) {

  def publish(invalidation: TokenInvalidation): Task[Unit] =
    producer
      .produce(
        topic,
        InvalidationCodec.keyOf(invalidation),
        InvalidationCodec.encode(invalidation),
        Serde.string,
        Serde.string
      )
      .unit

}

object InvalidationPublisher {

  def scoped(
      bootstrapServers: List[String],
      topic: String,
      properties: Map[String, String] = Map.empty
  ): ZIO[Scope, Throwable, InvalidationPublisher] =
    Producer
      .make(
        ProducerSettings(bootstrapServers)
          .withProperties(properties)
          .withProperty("acks", "all")
          .withIdempotence(true)
      )
      .map(new InvalidationPublisher(_, topic))

}
