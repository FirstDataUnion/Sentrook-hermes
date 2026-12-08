# sentrook (Hermes plugin)

Each release has an entry here, newest first, under a `## <version>` heading that matches `version` in
`plugin.yaml`. The release workflow refuses to run without one, and the catalog pull request quotes the entries
since the version the catalog pins.

## 0.2.0

- The first public release of the Sentrook plugin for Hermes. Sentrook checks each action the bot is about to
  take with the hosted Sentrook scan service, lets it run, asks you first, or blocks it, and holds a review from
  an unattended run until you answer. It needs a free FIDU account.
- Versions start again at 0.2.0, and from here each release has a plain version number with no pre-release
  tag. Sentrook is still a public beta; a 0.x version says the same. Earlier development builds were numbered
  `2.0.0-beta.N` and were not published to the catalog.
  If you have an earlier build installed, uninstall it and install this one: https://firstdataunion.org/sentrook/docs/hermes/quick-start/

