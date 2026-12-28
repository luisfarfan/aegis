---
name: aegis-secrets
description: Use development credentials through AEGIS without seeing or asking for their values. Use when a program run on this machine needs an API key, token, password or .env value, when a local variable is missing, when you need to call an API that wants a key, when the user hands over a new key, when a project has no aegis.yaml, or when an AEGIS call is denied or its session expired. Not for the variables of CI, a deploy or production.
---

# Working with credentials through AEGIS

AEGIS holds the values. A project's `aegis.yaml` names them by reference and is committed.
You run programs with them. Never read, print, copy or ask for a value, and never write one
to a file.

## Which way

| You need to | Do |
|---|---|
| run, test or build something that reads credentials | `aegis run -- <command>` |
| call an HTTP API yourself | `services_list` first: if a service covers it, use it and never hold the key |
| know whether a credential exists, or who uses it | `secrets_search`, `secrets_describe`, `secrets_dependencies` |
| add a credential that does not exist yet | prepare it by name; the owner types the value |
| set a variable of CI, a deploy or production | not through AEGIS: follow the project's own procedure |

`secrets_*` and `services_*` are tools of the `aegis` MCP server. `aegis` alone is the command
in your shell. Do not ask permission to use either: the owner already decided what they allow.

## Run something that needs credentials

From the project, in any worktree:

```sh
aegis run -- npm test
```

Any command works. It receives the development values `aegis.yaml` refers to, and they win
over the same names already in the environment. Quote a pipeline: `aegis run -- sh -c '… | …'`.
A program that does not read credentials does not need it.

Never run a command under it that prints the environment (`env`, `printenv`, `set`,
`docker compose config`), and do not write its values to files or logs. To know if a variable
arrives, ask only that:

```sh
aegis run -- sh -c '[ -n "$STRIPE_KEY" ] && echo set || echo missing'
```

When it refuses, the message says who does what. Give the owner the exact command:

| It says | Do |
|---|---|
| no aegis.yaml found | first, do the rules of the project or organization leave it out? Then do not create one: work without AEGIS and say so. If not, the worktree may be old: look for the file in the branch the project integrates into. If it is not there either, create it (below) |
| running without `X` (no value stored) | it is a warning, and the command ran: nothing, if your task does not use `X`. If it does: "A new variable", step 2 |
| agents may not use the values of the project yet | ask the owner to run `aegis owner allow` in the project, once |
| the session expired, was revoked, exceeds the maximum TTL, or there is none | ask the owner to run `aegis client renew` (`aegis client add claude-code` or `codex` if there is none), then repeat your call. No restart |
| it is the credential of a brokered service | use the service: `services_invoke` |
| it holds the same value as a production credential | stop. The project needs a separate development key; tell the owner which one |
| not a development secret, or an environment mismatch | you asked for another environment, and agents only run with development values. If the task is about production or staging, **stop and tell the user**: running it with development values is a different task. Only if you wanted development, drop `--env` |
| the gateway is older, or a command here does not exist | this machine's AEGIS is behind: ask the owner to update it |
| the gateway is not running | ask the owner to look at `aegis doctor` |

Do not go around a refusal: no reading `.env`, no `export` of a key, no unsetting variables
that identify you as an agent.

## A project without aegis.yaml

```sh
aegis project init --dry-run   # what it found, by name
aegis project init
```

Not if the rules of the project or organization leave it out. Review it, because names are a guess. Delete what is not a credential of this project. Delete
`required: false` where the project cannot start without one. If a credential already exists
(`secrets_search` finds it), point the variable to it with
`aegis project init --ref KEY=aegis://…`. Commit the file with your change: it has no values.

Then ask for the values it lacks ("A new variable", from step 2: `init` already bound the
names). The owner may also have to run `aegis owner allow` once, if `aegis run` says so.

`aegis project check` lists credentials the code uses and `aegis.yaml` does not declare. One
that AEGIS should not manage is declared as `KEY: {required: false}`, without a `ref`.

## A new variable

1. Is this the program that should hold it? A key in a frontend ends up in the browser: it
   belongs in the backend. Then bind the name, if `aegis.yaml` does not have it yet, and commit
   the file: `aegis bind NEW_API_KEY aegis://<project>/development/new-api-key`, where
   `<project>` is the `project:` of `aegis.yaml`.
2. Call `secrets_request_access` with `target_kind: "secret"`, `operation: "secret.write"`,
   that reference as `target`, and a `reason` the owner can judge. The reference already says the
   environment.
3. Tell the owner: "`NEW_API_KEY` is waiting for its value: run `aegis owner fill`, or
   open Agents in AEGIS Studio". It asks for every pending request, from any directory. Say where the key is created, and ask for one that
   is for development only.
4. Go on with what does not need it. `secrets_access_status` says when it is stored.

If the user pastes a key in the chat, do not repeat it, store it or use it. Say that it is now
in the transcript and should be replaced, and prepare the reference as above. If you do not know which project or variable it is for, ask.

## Call an API without its key

1. `services_list`, then `services_describe` for the operations and their parameters.
2. If the status is `approval_required`, call `secrets_request_access` with
   `target_kind: "service"`, `target: "<service>"`, `operation: "service.invoke"`,
   `service_operation: "<operation>"`, `environment` and a `reason`. Tell the owner the id:
   they run `aegis owner approve <id>`, or decide in Studio.
3. `services_invoke` with `service`, `operation` and its parameters. An approval covers that one
   operation and expires: ask again when it does.

No service for that API: say so. Declaring one is the owner's decision; a program of the
project can still use its own key with `aegis run`.

## What only the owner does

Everything under `aegis owner`, `aegis client` and `sudo` asks for their fingerprint or
password. Hand them the command, one at a time, and check the result afterwards.
