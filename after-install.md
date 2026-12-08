**Next: connect Sentrook to your FIDU account.**

```
hermes sentrook login
```

It prints a link to open on any device, where you sign in or create a free account. Until you do, Sentrook cannot check any call: it asks you about each tool call where you can answer and blocks it where nobody can, and never lets a call through unasked.

Then restart Hermes (`hermes gateway restart`) and run `hermes sentrook verify`.

No terminal on the machine Hermes runs on? Send `/sentrook login` to the bot in a direct message instead: the reply gives the same link, and no restart is needed.
