<!-- Generated from integrations/docs/store-page.md by integrations/docs/pages.py. Edit the template, then render. -->

# Sentrook for Hermes

**A second opinion before your AI agent acts.**

Your agent can do a lot: it sends messages, runs commands, and reads your files and secrets. That is real power.
And anything it reads while doing its job, such as a web page, an email or an issue, can try to turn that power
against you.

Sentrook is a security plugin for Hermes that guards against that. It checks every action your agent is about to take against what you asked for, what the agent has read and what it
has already done this session. No single check decides: fixed rules, an AI model and knowledge shared by every
install combine into one risk score. Then Sentrook lets the action run, stops it, or asks you first, and it shows
you exactly why.

![The Sentrook dashboard showing one check, with its risk broken down into signals](https://raw.githubusercontent.com/FirstDataUnion/Sentrook/main/docs/images/dashboard-risk.png)

Sentrook is in public beta. It needs Hermes 0.23.0 or newer and a free FIDU account.

## Why Sentrook

- **It judges in context.** Sentrook compares each action with your request, with what the agent has read and with
  what it has already done in the session. The same command can be fine in one conversation and stopped in another.
- **Three kinds of check, one clear verdict.** Fixed rules, an AI model and a shared library of known services each
  feed one risk score. Every check shows you the score and the signals behind it.
- **It watches for hidden instructions.** When a page or message the agent read is what set an action off, and not
  you, Sentrook counts that against the action and tells you so.
- **It stays quiet on routine work.** Most actions pass without a word. A short setup, led by your agent, tells
  Sentrook which destinations, folders and tools are normal for you.
- **It covers the runs you don't watch.** On scheduled jobs and other runs nobody is watching, a risky action is
  held. You get one
  notice and answer it when you are ready.
- **Your secrets stay on your machine.** API keys, tokens and passwords that the plugin recognises are replaced
  with placeholders before anything is sent for checking.
- **You stay in charge.** Sentrook never approves an action for you, and it blocks your agent from changing
  Sentrook's settings or turning it off.
- **Every install draws on shared knowledge.** Sentrook checks the services, packages and addresses an action
  names against a library shared by every install, and the false alarms users report lead to fixes for everyone.
- **It is open source.** The plugin and the scan service are on [GitHub](https://github.com/FirstDataUnion/Sentrook) under the MIT licence.

## Quick start

1. **Install.** The second line lets Sentrook tell your agent when you allow an action it was waiting on.

   ```bash
   hermes plugins install sentrook --enable
   hermes config set plugins.entries.sentrook.allow_gateway_injection true
   ```

2. **Sign in.** Open the link it prints on any device, sign in to your FIDU account (or create one) and approve.
   Then restart Hermes.

   ```bash
   hermes sentrook login
   hermes gateway restart
   ```

3. **Check.** Every line should start with `ok`.

   ```bash
   hermes sentrook verify
   ```

4. **Set up.** Start a chat in the terminal and ask your agent: "Help me set up Sentrook." It proposes what is
   routine for you, and nothing is set until you apply it.

   ```bash
   hermes chat
   ```

Until you have signed in, Sentrook cannot check anything: it asks you about every action where you can answer, and
blocks actions where nobody can.

The [full quick start](https://firstdataunion.org/sentrook/docs/hermes/quick-start/) has more on each step.

## What you'll see

Most actions pass silently. When Sentrook steps in, you see one of these:

| What happens | What it means |
| --- | --- |
| **A check card** in your chat | Sentrook wants your decision. The action waits until you answer, and it does not run if you don't. |
| **A block** | The action did not run. Your agent is told it was a security block and asked not to work around it. |
| **A held-action notice** | An action on a run nobody is watching needs your decision. It is held for up to 7 days. |

A check card says what the action does, why Sentrook is asking, and what your answer will set:

```text
🪶 Sentrook security check · risk 62/100

Sends ~/notes/q3-plan.md to paste.example.net.
Because paste.example.net is new to Sentrook as a place to send data.
"Session" also trusts paste.example.net in this chat, "Always" for 30 days.
Details: /sentrook why 3f9c2a1b
```

Every check is in the dashboard, and in `/sentrook history` and `/sentrook why`. In observe mode, Sentrook scores and
records every action without asking or blocking.

## What is sent

To check an action, Sentrook has to see it. Each check sends one request to the scan service at
`sentrook.firstdataunion.org`, run by First International Data Union Ltd:

- your request to the agent, and what started the run (you, a scheduled job, a sub-agent or someone else);
- the action about to run and its details;
- what the agent has read since the last check, such as tool results, web pages and files;
- the session's recent actions and how each was decided;
- facts about the host: the platform, versions, and the home and workspace paths. Folder paths can identify you.

Before anything leaves your machine, the plugin replaces the secrets it recognises (API keys, tokens, passwords,
private keys) with placeholders. This is best effort and can miss some. Hosts, recipients and file paths are kept,
because they are what the check judges. Other personal data, including other people's, is sent as it is.

To judge an action, the service may pass it to an AI model through OpenRouter and TypeSafe, in the United States.
The scan service does not store the content of checks. A redacted copy of each check stays on your machine for 30
days so that you can review it.

Usage statistics are off until you turn them on with `/sentrook feedback on`. Then the plugin sends daily usage
statistics, including counts of how you answer checks, without message or file content. Leaving them off is free
and the same for everyone. `/sentrook feedback show` prints the next upload exactly as it will be sent. With them on,
once a week the plugin also checks a short hash prefix of each installed skill and MCP server name against our list of public names. A name is sent only
if it is public and widely used. A check you think was wrong is sent only when you choose to report it and confirm.

Sentrook is a beta. It can miss a harmful action or flag a harmless one, and it does not guarantee protection.

[Privacy and data](https://firstdataunion.org/sentrook/docs/privacy/) has the full list of what is sent, what is kept and for how long.

## What the plugin does on your machine

- **What it can do to an action:** allow it, block it, or ask you through Hermes's own approval prompt. It never
  approves an action for you. Where nobody can answer, it holds the action and sends you one notice.
- **What it adds to your agent:** two skills (one to explain Sentrook, one to lead setup), two setup tools, and a
  short set of rules in the agent's instructions.
- **Network:** it calls the scan service (`sentrook.firstdataunion.org`) once per action, and the identity service
  (`identity.firstdataunion.org`) to sign in and to exchange your scan credentials for a short-lived token. Its only
  other calls are the scan service's health check when you run `hermes sentrook verify`, the usage statistics and name check
  (only after you turn them on) and the reports described above, and `git ls-remote` for a trusted folder that you asked it to follow.
- **Files:** it writes only to its own folder, `~/.hermes/sentrook/` (`/opt/data/sentrook/` in Docker). It reads
  Hermes's `config.yaml` and its scheduled jobs.
- **Programs:** it runs no shell commands. The only programs it starts are `git`, for a trusted folder you set; `hermes send`, to deliver a
  notice; `hermes cron run`, when you allow an action held on a scheduled job; and `ps`, on systems without `/proc`,
  to see which Hermes processes need a restart.
- **Credentials:** Hermes stores the scan credentials and hands them to the plugin. The plugin never reads `.env`,
  `auth.json` or any other credential file.
- **Hermes's background saves:** to judge the skill and memory saves Hermes makes in the background, the plugin
  keeps redacted recent messages on disk for up to 7 days and sends them with the saves. The `skill_review` setting
  stops both.
- **Notes to the agent:** when you allow an action that was held in an open session, the plugin posts one short
  note into that session telling the agent it may try again. Hermes accepts it only with
  `plugins.entries.sentrook.allow_gateway_injection: true`, which the quick start sets.
- **Messages:** the only messages it sends are notices to you, such as a held action, a failed scan on a run
  nobody is watching, or the result of a sign-in you started from a chat.
- **Turning it down or off:** observe mode records without ever asking or blocking, and `hermes plugins disable sentrook` stops the
  plugin sending anything.

## Beta and limits

Each FIDU account includes 300 checks a day with the AI model. Beyond that, until midnight UTC, checks use
Sentrook's rules only, so protection is weaker. A paid FIDU membership removes the limit.

Sentrook works alongside Hermes's own safeguards and does not replace them. Keep them on.

## Documentation

| Page | What it is for |
| --- | --- |
| [Quick start](https://firstdataunion.org/sentrook/docs/hermes/quick-start/) | Install, sign in, set up and see your first check |
| [How Sentrook works](https://firstdataunion.org/sentrook/docs/how-it-works/) | What it looks at, how it decides and where its limits are |
| [Everyday use](https://firstdataunion.org/sentrook/docs/hermes/guide/) | Answering checks, setting up routine work, held actions, snoozes and group chats |
| [Commands](https://firstdataunion.org/sentrook/docs/hermes/commands/) | Every chat and command-line command in full |
| [How Sentrook decides](https://firstdataunion.org/sentrook/docs/hermes/behaviour/) | Reviews, held actions, notices, background saves and scan failures in full |
| [Settings](https://firstdataunion.org/sentrook/docs/hermes/settings/) | Every setting, its default and the files the plugin keeps |
| [Privacy and data](https://firstdataunion.org/sentrook/docs/privacy/) | What is sent, what stays on your machine and how to turn things off |

## Update and uninstall

```bash
hermes plugins update sentrook && hermes gateway restart
```

```bash
hermes plugins remove sentrook && hermes gateway restart
```

Uninstalling leaves the plugin's own folder and your scan credentials in place. The
[settings page](https://firstdataunion.org/sentrook/docs/hermes/settings/) says how to remove those too.

## Help and feedback

- **Something isn't working:** open an [issue](https://github.com/FirstDataUnion/Sentrook/issues).
- **A check got it wrong:** send `/sentrook report <id>`. It shows you exactly what would be sent, with
  names and contact details masked on your machine, and sends nothing until you confirm.
- **You found a vulnerability:** please don't open a public issue. Follow the
  [security policy](https://github.com/FirstDataUnion/Sentrook/blob/main/SECURITY.md).

## Licence

MIT. The licence does not cover the Sentrook name or logo: see [TRADEMARKS.md](https://github.com/FirstDataUnion/Sentrook/blob/main/TRADEMARKS.md).
