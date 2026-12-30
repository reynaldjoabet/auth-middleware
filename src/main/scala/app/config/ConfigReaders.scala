package app.config

import com.comcast.ip4s.{Host, Port}
import pureconfig.error.CannotConvert
import pureconfig.ConfigReader

given ConfigReader[Host] =
  ConfigReader[String].emap(hostName =>
    Host
      .fromString(hostName)
      .toRight(CannotConvert(hostName, "Host", "not a valid hostname or IP"))
  )

given ConfigReader[Port] =
  ConfigReader[Int].emap(portNumber =>
    Port
      .fromInt(portNumber)
      .toRight(CannotConvert(portNumber.toString, "Port", "must be in 1..65535"))
  )
