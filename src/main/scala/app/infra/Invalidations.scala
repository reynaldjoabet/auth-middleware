package app.infra

import scala.concurrent.duration.Duration

import cats.effect.{IO, Resource}

import auth.revocation.InvalidationStore
import app.config.AppConfig
import app.infra.kafka.KafkaInvalidations

/**
  * The Kafka-fed revocation copy, when `app.revocation.kafka` is enabled.
  */
object Invalidations {

  def resource(appConfig: AppConfig): Resource[IO, Option[InvalidationStore[IO]]] =
    if (appConfig.revocation.kafka.enabled)
      KafkaInvalidations.resource[IO](appConfig.revocation.kafka).map(Some(_))
    else Resource.pure(None)

  /**
    * With the feed on, revocation checks are map reads: a per-node revocation cache in front of
    * them would only delay revocations, so it is switched off.
    */
  def withoutRevocationCache(appConfig: AppConfig): AppConfig =
    if (!appConfig.revocation.kafka.enabled) appConfig
    else
      appConfig.copy(auth =
        appConfig.auth.copy(cache = appConfig.auth.cache.copy(revocationTtl = Duration.Zero))
      )

}
