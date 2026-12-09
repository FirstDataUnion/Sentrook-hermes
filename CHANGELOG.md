# sentrook (Hermes plugin)

Each release has an entry here, newest first, under a `## <version>` heading that matches `version` in
`plugin.yaml`. The release workflow refuses to run without one, and the catalog pull request quotes the entries
since the version the catalog pins.

## 0.2.1

- `/sentrook help` is rewritten in plain words and grouped by task: getting set up, calls held while nobody was
  watching, what Sentrook did, allowing routine work, and people and chats you know. It ends with a link to the
  commands page, which lists every option.
- A word `/sentrook` does not know now answers "Command not recognised. Please try /sentrook help for a list of
  commands." instead of the whole list.
- `/sentrook setup apply` now starts its reply with a plain line saying whether it worked, such as "✅ Done: Sentrook
  set 3 items from your setup list and will stop asking you about the work they cover.", or what was only partly
  done or not set.

## 0.2.0

- The first public release of the Sentrook plugin for Hermes. Sentrook checks each action the bot is about to
  take with the hosted Sentrook scan service, lets it run, asks you first, or blocks it, and holds a review from
  an unattended run until you answer. It needs a free FIDU account.
- Versions start again at 0.2.0, and from here each release has a plain version number with no pre-release
  tag. Sentrook is still a public beta; a 0.x version says the same. Earlier development builds were numbered
  `2.0.0-beta.N` and were not published to the catalog.
  If you have an earlier build installed, uninstall it and install this one: https://firstdataunion.org/sentrook/docs/hermes/quick-start/

