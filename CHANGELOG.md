# sentrook (Hermes plugin)

Each release has an entry here, newest first, under a `## <version>` heading that matches `version` in
`plugin.yaml`. The release workflow refuses to run without one, and the catalog pull request quotes the entries
since the version the catalog pins.

## 0.3.0

- Usage statistics are now off until you turn them on with `/sentrook feedback on`. Nothing is counted, looked up or
  sent before that, the weekly install profile included. This applies to existing installs too: if you had them on,
  run `/sentrook feedback on` again to keep sending them. After `hermes sentrook login` or `/sentrook login`, a line
  asks whether you would turn them on and gives the command; it is not shown once they are on.
- Each Hermes profile keeps its own Sentrook files. When one Hermes serves several profiles, a profile's grants, held
  calls, logs and keys now live in that profile's home, and a grant made in one profile no longer applies in another.
- A background save Sentrook holds is now held and not saved. Sentrook no longer puts it in Hermes's pending list,
  and never changes or deletes anything there. To keep a held save, ask the agent for it in a chat. A change to memory
  entries on a verified Hermes is still left to Hermes's own approval list, as before.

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

