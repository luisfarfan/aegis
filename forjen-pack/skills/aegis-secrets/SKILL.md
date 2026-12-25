---
name: aegis-secrets
description: Use a project's development credentials through AEGIS without seeing or asking for their values. Use when a program needs an API key, token or .env value, when a variable is missing, when the user hands over or mentions a new key, when a project has no aegis.yaml, or when an AEGIS call is denied or its session expired.
---

# Working with a project's credentials

AEGIS holds the values. A project's `aegis.yaml` names them by reference and is committed.
You run programs with them; you never read, print, copy or ask for a value, and you never
write one to a `.env` file.

## Run something that needs credentials

From the project, in any worktree:

```sh
aegis run -- npm test
```

Any command works. It gets the development values `aegis.yaml` refers to. Do not run
commands that print the environment (`env`, `printenv`, `set`) under it.

If it refuses, the message says who does what. Pass the command on to the owner as written:

| It says | Do |
|---|---|
| no aegis.yaml | `aegis project init` (below) |
| the project is not allowed | ask the owner to run `aegis owner allow` in the project, once (or `aegis owner allow --all` for every project) |
| no value is stored yet, or "running without …" | ask the owner to run `aegis owner fill` in the project (`--from .env` if a local file has them) |
| the session expired, was revoked, or there is none | ask the owner to run `aegis client renew` (or `aegis client add <client>`). Then repeat your call: nothing needs a restart |
| a reference is production | stop: agents never get production this way |

## A project without aegis.yaml

```sh
aegis project init --dry-run   # what it found, by name
aegis project init
```

Review it: names are a guess. Remove variables that are not credentials of this project, remove
`required: false` where it cannot start without one, and point a variable
at an existing reference when there is one (`secrets_search` finds them;
`aegis project init --ref KEY=aegis://…`). Commit it with your change. It holds no values.

## A new variable

1. `aegis bind NEW_API_KEY aegis://<project>/development/new-api-key`
2. Call `secrets_request_access` with `target_kind: secret`, `operation: secret.write`, that
   reference and a reason.
3. Tell the owner it is waiting: they type the value with `aegis owner fill`, or in Studio
   under Agents.

If the user pastes a key into the chat, do not store it yourself or repeat it. Say it is now
in the transcript and should be replaced, prepare the reference as above, and let them type
the new one.

`aegis project check` lists credentials the code uses and `aegis.yaml` does not declare. One
AEGIS should not manage is declared as `KEY: {required: false}`.

## Not through here

Production, and calling an API without the key ever reaching your process: use
`services_list`, `services_describe` and `services_invoke`.
