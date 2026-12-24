addSbtPlugin("org.scalameta"     % "sbt-scalafmt"        % "2.6.2")
addSbtPlugin("org.playframework" % "sbt-plugin"          % "3.1.0-M9")
addSbtPlugin("com.github.sbt"    % "sbt-native-packager" % "1.13.0")
addSbtPlugin("com.timushev.sbt"  % "sbt-updates"         % "0.7.1")
// addSbtPlugin("com.github.sbt" % "sbt-javaagent" % "0.1.8")
addSbtPlugin("pl.project13.scala" % "sbt-jmh" % "0.4.8")

// Metals, with sbt as its build server, adds sbt-debug-adapter to its own (git-ignored)
// project/metals.sbt. That plugin brings in scalameta's parsers for Scala 2.13, Play's Twirl
// brings in the same library for Scala 3, and sbt refuses to load both. Keep only Twirl's.
// Without Metals nothing here needs the 2.13 one. Remove this once the two plugins agree.
excludeDependencies += ExclusionRule("org.scalameta", "parsers_2.13")
