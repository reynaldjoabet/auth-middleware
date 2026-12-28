package app.infra.kafka

import java.time.Instant
import java.util.{List as JList, UUID}

import scala.concurrent.duration.DurationInt

import app.infra.TestServers
import auth.{KafkaInvalidationSettings, KafkaServers, KafkaTopic, TimeLimit}
import auth.revocation.{InvalidationStore, TokenInvalidation}
import org.apache.kafka.clients.admin.{Admin, NewTopic}
import zio.{Scope, Task, ZIO}
import zio.kafka.producer.{Producer, ProducerSettings}
import zio.kafka.serde.Serde
import zio.test.*

/**
  * [[KafkaInvalidations]] against a real broker. Each test has a topic of its own with three
  * partitions, so a node that read only some of them would miss invalidations and fail.
  */
object KafkaInvalidationsSpec extends ZIOSpecDefault {

  private def settings(servers: String, topic: String) =
    KafkaInvalidationSettings(
      enabled = true,
      bootstrapServers = KafkaServers.assume(servers),
      topic = KafkaTopic.assume(topic),
      maxTokenLifetime = TimeLimit.assume(1.hour),
      maxStaleness = TimeLimit.assume(30.seconds),
      freshnessCheckInterval = TimeLimit.assume(200.millis),
      retryBackoff = TimeLimit.assume(500.millis),
      properties = Map.empty
    )

  private def admin[A](servers: String)(use: Admin => A): Task[A] =
    ZIO.attemptBlocking {
      val client = Admin.create(java.util.Map.of[String, Object]("bootstrap.servers", servers))
      try use(client)
      finally client.close()
    }

  private final case class Topic(
      settings: KafkaInvalidationSettings,
      publisher: InvalidationPublisher
  )

  private def topic: ZIO[Scope, Throwable, Topic] =
    for {
      servers   <- TestServers.kafkaServers
      name       = s"invalidations-${UUID.randomUUID()}"
      _         <- admin(servers)(_.createTopics(JList.of(new NewTopic(name, 3, 1.toShort))).all().get())
      publisher <- InvalidationPublisher.scoped(List(servers), name)
    } yield Topic(settings(servers, name), publisher)

  private def eventually(check: Task[Boolean]): Task[Unit] =
    (check <* ZIO.sleep(zio.Duration.fromMillis(50)))
      .repeatUntil(identity)
      .timeoutFail(new AssertionError("not seen in time"))(zio.Duration.fromSeconds(60))
      .unit

  private def allRevoked(invalidationStore: InvalidationStore, jtis: List[String]): Task[Boolean] =
    ZIO.foreach(jtis)(invalidationStore.isRevoked).map(_.forall(identity))

  private def jtis(): List[String] = List.fill(30)(UUID.randomUUID().toString)

  private def later: Instant = Instant.now().plusSeconds(600)

  private def publish(topic: Topic, jtis: List[String]): Task[Unit] =
    ZIO.foreachDiscard(jtis)(jti => topic.publisher.publish(TokenInvalidation.Token(jti, later)))

  def spec = suite("KafkaInvalidations")(
    test("a node that starts later replays what was published before it, then is ready") {
      for {
        topic  <- topic
        revoked = jtis()
        _      <- publish(topic, revoked)
        _      <- topic.publisher.publish(
               TokenInvalidation.Subject("u-7", Instant.now(), Some("roles-changed"))
             )
        invalidationStore <- KafkaInvalidations.scoped(topic.settings)
        early             <- invalidationStore.isRevoked(revoked.head).either
        _                 <- eventually(invalidationStore.ready)
        all               <- allRevoked(invalidationStore, revoked)
        other             <- invalidationStore.isRevoked("other")
        cutoff            <- ZIO.foreach(invalidationStore.subjects)(_.revokedBefore("u-7"))
      } yield assertTrue(early.isLeft, all, !other, cutoff.flatten.isDefined)
    },
    test("every node sees every invalidation") {
      for {
        topic                   <- topic
        firstInvalidationStore  <- KafkaInvalidations.scoped(topic.settings)
        secondInvalidationStore <- KafkaInvalidations.scoped(topic.settings)
        _                       <- eventually(firstInvalidationStore.ready) *> eventually(secondInvalidationStore.ready)
        revoked                  = jtis()
        _                       <- publish(topic, revoked)
        _                       <- eventually(allRevoked(firstInvalidationStore, revoked))
        _                       <- eventually(allRevoked(secondInvalidationStore, revoked))
      } yield assertCompletes
    },
    test("a missing topic keeps the node not ready, and is not created behind its back") {
      for {
        servers           <- TestServers.kafkaServers
        name               = s"missing-${UUID.randomUUID()}"
        invalidationStore <- KafkaInvalidations.scoped(settings(servers, name))
        _                 <- ZIO.sleep(zio.Duration.fromSeconds(3))
        ready             <- invalidationStore.ready
        topics            <- admin(servers)(_.listTopics().names().get())
      } yield assertTrue(!ready, !topics.contains(name))
    },
    test("a malformed record is skipped; what follows it is applied") {
      for {
        topic             <- topic
        invalidationStore <- KafkaInvalidations.scoped(topic.settings)
        _                 <- eventually(invalidationStore.ready)
        raw               <- Producer.make(ProducerSettings(topic.settings.servers))
        jti                = UUID.randomUUID().toString
        // Same key, so the same partition: the good record sits behind the bad one.
        _     <- raw.produce(topic.settings.topic, s"jti:$jti", "{not json", Serde.string, Serde.string)
        _     <- publish(topic, List(jti))
        _     <- eventually(invalidationStore.isRevoked(jti))
        ready <- invalidationStore.ready
      } yield assertTrue(ready)
    }
  ) @@ TestAspect.withLiveClock @@ TestAspect.timeout(zio.Duration.fromSeconds(180))

}
