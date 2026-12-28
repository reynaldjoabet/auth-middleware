package app.config

import cats.effect.Sync
import cats.syntax.either.*
import cats.syntax.flatMap.*
import cats.syntax.functor.*

import pureconfig.error.ConfigReaderException
import pureconfig.ConfigSource

object AppConfigLoader {

  def load[F[_]](using F: Sync[F]): F[AppConfig] =
    F.fromEither(
      ConfigSource.default
        .at("app")
        .load[AppConfig]
        .leftMap(ConfigReaderException[AppConfig](_))
    ).flatTap(appConfig =>
      // Force every config-derived invariant at startup: AccessTokenConfig.require,
      // introspection completeness, and nonce key material decoding — a bad
      // value must fail the boot, not the first request that exercises it.
      F.delay {
        val _ = appConfig.auth.toAccessTokenConfig
        val _ = appConfig.auth.introspectionConfig
        val _ = appConfig.auth.dpop.nonce.decodedKey
        val _ = appConfig.auth.dpop.nonce.decodedPreviousKeys
      }.void
    )

}
