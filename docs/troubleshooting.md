# Troubleshooting

Symptom-first fixes for the common AgentVault snags. Start with `av version` — it reports
both binary versions, the active key tier, and the socket path without needing an unlocked
vault.

## Exit codes

Every `av` command exits with a stable, secret-free code you (or your agent) can branch
on:

| Code | Meaning | What to do |
|------|---------|------------|
| `0` | success (`av run` also propagates the child's own exit code) | — |
| `1` | generic failure (setup / IO / unexpected daemon error) | check the stderr message and `av version` |
| `2` | bad request (usage error, unknown profile/name, bad ref) | fix the command or `agentvault.yaml` |
| `69` | vault locked | the agent runs `av unlock` to request native approval from the user (biometrics when available) |
| `77` | access denied (a `dangerous`-tier secret, Touch ID canceled/failed) | re-run and approve the prompt |
| `80` | `av read` refused — stdout is not a terminal | use `av run`; `av read` only prints to a real TTY |

## The daemon isn't running

`av version` shows `avd  (not running)`, or commands fail to reach the socket.

```sh
av service on      # register avd to start at login and bring it up now
av version         # avd should now show a version
```

`avd` also starts lazily the first time `av` dials the socket, so most commands bring it
up on their own — `av service on` is the explicit form and (re-)registers the login item.

If it still won't start, check the logs:

```sh
tail -f ~/Library/Logs/agentvault/avd.err.log
```

The audit log (which secret was issued, when, to which profile; never a value) is
`~/Library/Logs/agentvault/audit.jsonl` on macOS and `$XDG_STATE_HOME/agentvault/audit.jsonl`
(default `~/.local/state/agentvault/`) on Linux. Up to 0.4.0 it was next to the socket, in
a directory that cache cleaners clear; `avd` moves the earlier file on its first start.
A file holds at most 10 MB. A full `audit.jsonl` becomes `audit.jsonl.1`, the earlier
`.1` becomes `.2`, and so on up to `.5`; the oldest is deleted. At a usual rate (about
40 KB a day) that is more than a year of history.

If something clears the socket's directory (`~/Library/Caches/agentvault`) under a running
`avd`, that daemon exits within seconds and the next `av` command starts a new one.

`avd` must run in your **GUI session** (that is what makes Touch ID presentable); the
login item registered by `av setup` / `av service on` runs it there. See
[running avd at login](launchagent.md).

## What a Touch ID prompt says

Every prompt of `avd` names what is asked and who asks:

```
AgentVault is trying to unlock the vault for 15 minutes. Asked by "av run --profile ci
-- npm test" (started by claude, node) in ~/proj.
```

- The first part is the operation: unlock the vault, use a `dangerous` secret (with its
  name and profile), or decrypt, replace or delete a `dangerous` SOPS identity.
- `Asked by` is the command that connected to `avd`, the programs that started it
  (shells are left out), and its directory. Of a long path only the last two parts are
  shown. A command that runs in the background has no "started by" part.
- This text is information, not proof: a process of your user sets its own arguments and
  can run a copy of any program under any name. It tells you which of your agents asks;
  it does not stop a hostile process.
- On Linux the prompt is the one of polkit, with a fixed text.

A read of a Bitwarden item can show a second prompt, "Bitwarden is trying to unlock your
vault". The Bitwarden app shows it with its own fixed text; `avd` cannot add to it. It
comes right after the AgentVault prompt, or with no AgentVault prompt when the vault is
already unlocked.

## Touch ID prompt never appears

`av unlock` returns immediately with `locked` and no prompt shows.

This means `avd` is not in the GUI/Aqua session. A system `LaunchDaemon` (session 0) has
no GUI and `LocalAuthentication` fails silently there. The login item registered by
`av service on` runs `avd` as a per-user agent in your GUI session — re-run it and
confirm it is not a `LaunchDaemon`. See
[launchagent.md](launchagent.md#why-not-a-launchdaemon).

## After `brew upgrade`, commands behave oddly

The already-running `avd` keeps serving the **old** code until it is restarted. AgentVault
self-heals this: on the next command, if `av` sees a version skew (both release builds), it
shuts the stale daemon down, lets the new binary take over, and retries — no manual
restart needed.

If you ever need to force it:

```sh
av service off && av service on   # bounce the login item; the new binary takes over
av version                        # av and avd versions should now match
```

`av version` prints a loud warning when `av` and `avd` versions differ.

> **Agents never restart the daemon.** With `AV_NO_PROMPT=1`, an agent that hits a stale
> daemon gets a clear "avd outdated — ask a human" error and pauses, rather than
> restarting a shared service.

## "vault locked" / exit 69 in an agent

The agent adapter exports `AV_NO_PROMPT=1`, so ordinary secret operations return exit
69 when the vault is locked. Tell the user you are requesting access, then run this
command yourself:

```sh
av unlock      # native approval (biometrics when available) → "unlocked for 15m"
```

The user completes the system prompt using biometrics when available or the platform's
configured authentication method. Explicit `av unlock` still requests approval with
`AV_NO_PROMPT=1`; keep it for ordinary secret operations. Do not ask the user to type the
command. Wait for unlock to succeed, then retry the original operation. If approval is
canceled, denied, or times out, or authentication is unavailable, stop the dependent
operation and report the result. Never bypass authentication or repeat prompts in a loop.
See [agent integration](agent-integration.md#what-the-agent-must-know).

When `av unlock` itself fails, it prints the reason:

| `av unlock` prints | Meaning | Do |
| --- | --- | --- |
| `unlock could not request approval: the approval prompt cannot be shown: the screen is locked …` (exit 69) | Nobody was asked: macOS shows no approval prompt on a locked screen, or `avd` has no GUI session. | Ask the user to unlock the screen (not to type `av unlock`), then run `av unlock` again. |
| `unlock could not request approval: …` with another reason (exit 69) | Authentication is unavailable (for example the Secure Enclave key cannot be reached). | Report the printed reason. |
| `unlock was not approved (canceled, failed, or timed out)` (exit 77) | The user saw the prompt and did not approve it. | Stop and report; do not prompt again in a loop. |

Agents that run `av unlock` at the same moment share one prompt.

## `av add` shows a hex string / wrong value stored

Older builds could corrupt a value containing a trailing newline (the macOS `security`
tool returns such values as a hex dump). This is fixed in current releases. If you stored
a bad value with an old build, rotate and re-add:

```sh
av setup --rotate     # fresh identity + vault (Touch ID)
av add NAME           # re-enter the value
```

Make sure `av version` shows matching, current versions first.

## `av run` says no profile / "profile not found"

- You're not in a directory with an `agentvault.yaml`, or the profile name is wrong.
- `--profile` defaults to `smoke`; pass `--profile <name>` to select another.
- Check the file parses and the names match:

  ```sh
  av run --profile <name> -- env | grep -v '^_'   # values appear masked as {{AV:NAME}}
  ```

See [the manifest reference](getting-started.md#the-manifest-agentvaultyaml) for the exact
schema (every entry needs a `ref` and a `tier` of `normal` or `dangerous`).

## A secret reached the agent's context anyway

If text containing a real value reached the model, the most likely cause is an **unhooked
ingress channel** — layer 2 only redacts channels the scrub hook is wired onto. Audit your
hook matcher against the [scrub-coverage contract](agent-integration.md#the-scrub-coverage-contract):
shell output, file reads, tool/MCP output, and web results must all be intercepted. If a
channel is covered and a value still leaked, that is a security bug — see
[reporting issues](security-model.md#reporting-issues).

## The scrub hook isn't firing

- Confirm the hook is executable: `ls -l .claude/hooks/av-scrub.sh` (should be `0755`).
- Confirm the `PostToolUse` block was merged into your live settings (the generated
  `.claude/agentvault.hooks.json` is a **template to merge**, not applied automatically).
- Confirm the matcher names match your agent version's tool names (`claude --version`).

See [agent integration](agent-integration.md#wire-the-hook-posttooluse).

## `sops` can't decrypt through AgentVault

`sops` reports "Recovery failed because no master key could be found", or `no identity
matched any of the recipients`.

**Read the whole error box.** `sops` word-wraps it, so the line that names the real problem
arrives split across two rows with the box rule between them — a plain `grep` for it never
matches. Join the lines first:

```sh
sops -d secrets.enc.yaml 2>&1 | tr '\n' ' ' | tr -d '|' | tr -s ' '
```

`"av" plugin not found: exec: "age-plugin-av": executable file not found in $PATH` and `no
identity matched any of the recipients` sit under the same generic summary and are easy to
confuse. They are different failures: the first means age never started the plugin, the
second means the plugin ran and rejected every stanza. For the second, `av sops ls` tells a
stale pointer from a file that genuinely is not yours.

Full symptom table in [the SOPS guide](sops.md#troubleshooting).

## Test-only env vars leaked into real use

`AV_TEST_AUTH`, `AV_TEST_ENCLAVE`, and `AV_TEST_KEYSTORE` select stubbed presence /
enclave / keystore for CI and the smoke scripts. They **bypass the hardware and keychain
protections** and must never be set in real use. If `av version` or behavior looks wrong,
check your environment for a stray `AV_TEST_*`.
