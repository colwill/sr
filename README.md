<p align="center" style="width:100%"><a href="https://github.com/colwill/sr" target="_blank"><img src="logo.png" alt="RUNSR Logo"></a></p>


# SR (Sentient Records)

PRs really suck;

1. They are slow
2. They are blocking
3. They don't scale with AI usage 
4. They result in loss of human involvement when automated
5. They result in less collaboration between teams as a result of automation

SR is a process for the next generation of software teams. It replaces the pull request with signed
records of what was asked for (by whom), what changed and why the changes were made. rsr checks everything it can automatically, so humans can focus on the intent, the risks and the decisions.

<p align="center"><a href="demo/rsr-live-review.mp4"><img src="demo/rsr-live-review.png" alt="A recording of two engineers pairing on a change with rsr live" width="100%"></a></p>

The command-line tool is `rsr`.

| tool | Solves | Humans | What rsr checks |
|---|---|---|---|
| Intent contracts (`rsr intent`) | Is it correct? | Approve the spec before the code is written | Signed approval, frozen tests, path and size policy |
| Ledger (`rsr ledger`) | Who asked for this, and how? | Read the intent and the prompts | Hash chain and ed25519 signatures |
| Change brief (`rsr summary`) | What changed? | Acknowledge flagged risks | Reproducible static and semantic analysis |
| Sampling audits (`rsr audit`) | How much should we trust this flow? | Walk through a random sample of hunks | A seeded sample that anyone can recompute |
| Decision journal (`rsr decisions`) | Why is the code like this? | Record and endorse decisions | Links from each line of code to its decisions |

## Requirements

- git on your PATH. rsr uses your existing git credentials, so it works with any git host.
- Linux or macOS for the prebuilt binaries. Windows builds are published but have not been tested.
- Claude Code (optional). rsr records its prompts and agent actions automatically.
- [ccc](https://github.com/colwill/ccc) 2.0.0 or later (optional). rsr uses its analysis when it finds it. See
  [With ccc](#with-ccc).
- Rust (stable), if you build from source.

## Install

```sh
curl -fsSL https://raw.githubusercontent.com/colwill/sr/refs/heads/main/install.sh | bash
```

The script downloads the release binary for your platform, checks it against the release's `SHA256SUMS` file, and
installs it in `~/.local/bin`.

| Variable | Effect |
|---|---|
| `RSR_VERSION` | Release tag to install (default: latest) |
| `RSR_INSTALL_DIR` | Install directory (default: `~/.local/bin`) |
| `RSR_BASE_URL` | Download from a mirror instead of GitHub Releases |
| `RSR_OS`, `RSR_ARCH` | Skip platform detection |

To build from source, run `cargo build --release && ./target/release/rsr install`.

## Review a change

Run `rsr` on a branch of your repository. The first time, rsr asks for the records repository, lists the files and
the branch that it will create in your repository, and waits for you to agree. It does not commit anything. Then it
asks whether to install the Claude Code hook. After that, it takes you through these steps in order and remembers
where you stopped.

1. **Intent** (`rsr intent`). Write the problem, the acceptance criteria, the frozen tests and the paths that may
   change, then approve it. Approving signs the intent. Editing it afterwards cancels the approval.
2. **Ledger** (`rsr ledger`). Work with your agent. With the hook installed, every prompt, file edit and reply is
   added to a signed hash chain. Each entry names its source. Your prompts, notes and decisions name you, and the
   agent's replies, tool calls and commits name `Agent-<your name>`. Close the ledger session when you are done.
3. **Summary** (`rsr summary`). Commit, then read the change brief. You must acknowledge each flagged risk, such as
   possible secrets, removed tests, changes to frozen tests, paths outside the policy, public API changes and new
   dependencies.
4. **Audit** (`rsr audit`). Judge a random sample of hunks. Each hunk is shown with the prompt that produced it.
   The sample size depends on the flow's track record, and the seed comes from the change itself, so nobody can
   choose the sample.
5. **Decisions** (`rsr decisions`). Record the decisions behind the change and endorse them, or confirm that none
   were needed.

Then `rsr pr` signs every record and writes `PR.md` for your pull request.

When every engineer has signed off, `rsr pr` also writes a review report to `.rsr/local/reports/<change>.html`.
The report is a single HTML file, and it is never committed. It shows the intent, the ledger, the change brief,
the audit sample, the decisions, the sign-offs and the result of every check. Run `rsr pr report` to write it
again, or `rsr pr report --out <path>` to write it somewhere else.

| Command | What it does |
|---|---|
| `rsr status` | Shows the checklist for this branch's change |
| `rsr <step>` | Goes straight to a step |
| `rsr verify` | Runs every check again and exits with 1 if one fails, for CI |
| `rsr verify --commit <rev>` | Checks a merged commit against the records it names, for CI |
| `rsr init --records <url>` | Sets up `.rsr/` and the records repository without asking questions |
| `rsr records` | Shows where the records are kept, and pushes and fetches them |
| `rsr decisions why src/lib.rs:42` | Shows the decisions behind a line of code |
| `rsr ledger install-hook` | Records Claude Code sessions automatically |
| `rsr ledger import <transcript.jsonl>` | Records a Claude Code session after it has ended |
| `rsr ledger import --ccc` | Records the Claude Code and Copilot prompts that ccc found for the change |

### Branches

Changes go to the `rsr/default` branch, not to `main`. `rsr init` creates `rsr/default` from your main branch and
switches to it. The new branch has no upstream, so a plain `git push` from it cannot reach `main`.

Start each change on its own branch from `rsr/default` (`git switch -c my-change rsr/default`), and open the pull
request against `rsr/default`. `rsr pr` prints the `gh pr create` command for this. Your release process decides
when `rsr/default` is merged into `main`. To make `rsr/default` the default branch on GitHub, run
`gh repo edit --default-branch rsr/default`.

rsr refuses to work on `main` or `master` unless you pass `--use-main`, and the Claude Code hook records nothing on
those branches. Set `RSR_USE_MAIN=1` to lift this for the hook or in CI. If `.rsr/config.toml` still says
`base = "main"`, run `rsr init` again to switch to `rsr/default`.

## Pair programming

```sh
rsr live <repo>               # <repo> is a local path, a git URL or a GitHub owner/repo
rsr live --join <join code>   # your partner runs the line that rsr live shows you
```

1. The first engineer describes the problem. The partner approves it or asks for changes.
2. You take turns, one prompt each. On your turn, type a prompt for the agent, or `/note`, `/decide`, `/pass` or
   `/done`.
3. When one of you proposes `/done` and the other agrees, the code is frozen. Each of you then reviews it
   separately, with your own risk acknowledgements and your own audit sample.
4. When you have both reviewed it, you both sign off, and rsr writes `PR.md` with links to the whole session.

The code is on the branch `rsr/live/<id>`, and the records go to the records repository. If an audit finds a
defect, reopen the session, fix it and agree to finish again. A recording of a pair session is in [demo/rsr-live-review.mp4](demo/rsr-live-review.mp4).

Set `agent.command` in `.rsr/config.toml` to have rsr run the agent on your turn, for example
`["claude", "-p", "--permission-mode", "acceptEdits", "{prompt}"]`. Without it, rsr shows you the prompt to run in
your own agent.

### How updates sync to your colleague

By default, rsr sends updates through a cache that runs inside `rsr live` on each computer, so no server is
needed. The engineer who starts the session hosts the cache, and the partner's copy receives each update as soon
as it is written. In testing, an update reached the partner in under 100 ms. Each update is a git bundle, so
commit ids and signatures stay the same.

The join code is a single line of text. Send it to your partner privately, as you would send a password. rsr removes any password or
token from the repository URL before it puts the URL in the join code, and it never writes the join code to the config file. Modified join codes are rejected.

If your partner runs the command inside a clone of the repository, rsr uses that clone. Otherwise rsr shows the
repository URL, asks your partner to confirm it, and clones the repository into `~/.local/share/rsr/live/`. Inside a
clone, `rsr live --join <id>` also joins a session by its id.

A join code on the command line can be read by other users of the same computer while `rsr live` runs, and it is
saved in your shell history. On a computer that other people use, run `rsr live --join` without the code, and rsr
asks you to paste it.

### What a live session commits and pushes

Before you start a session or join one, `rsr live` lists what it will commit and push and where, and waits for you
to agree. It does not ask again when you return to a session that you are already in.

- rsr commits the code that the agent writes on each turn to the branch `rsr/live/<id>` in your repository. The
  commit message names the turn and the engineer. It does not contain the prompt.
- The session's records, which are the intent, every prompt and reply, the decisions and the sign-offs, go to the
  records repository after every update and again when everyone has signed off. They never go to the project's
  repository. If no records repository is set, `rsr live` asks for one, and it does not start without one.
- rsr pushes the code branch to the git remote once, after everyone has signed off. You choose when to open the PR to `auto-merge` into `main`.

If the cache cannot be used, the session can move to git.

- If the host's cache cannot start, the session uses git from the beginning. `rsr` pushes the code branch to the
  git remote after every update.
- `push = "end"` (The default) means a partner who cannot reach the host's cache cannot join through git, because the
  code branch is not on git until everyone has signed off. rsr stops with an error that asks for the join code.
- `push = "turn"`, rsr pushes the code branch to the git remote after every turn. A partner who joins with the
  session id instead of the join code, or who cannot reach the host's cache, then joins through git. The host's rsr
  checks git every `poll_seconds` (3 by default), finds the partner's update and moves the whole session to git.

Once a session has moved to git, it stays on git. Over git, each turn reaches your partner within a few seconds.

```toml
# .rsr/config.toml
[live]
transport = "kvc"      # the default. The other choices are "git" and "kv"

[live.kvc]
listen = "0.0.0.0:0"   # the default. Listens on every network interface, on a port the system picks
push = "end"           # the default. Pushes the code branch to git once, after sign-off
router = true          # the default. Asks the router to forward the port
```

`push = "turn"` pushes the code branch after every update, and `push = "never"` never pushes it. With
`push = "never"`, rsr never uses git for the session and stops with an error when the cache cannot be used. The
`push` setting applies only to the code branch. The records always go to the records repository. To use only git,
set `transport = "git"`. Repositories that were set up with an older version of rsr may have `push = "turn"` or
`transport = "git"` in `.rsr/config.toml`, and they keep that behaviour until you change it.

### Connecting across networks

The partner's computer must be able to open a TCP connection to the host's computer. The join code holds up to
three addresses. They are the host's address on the local network, its public IPv6 address if it has one, and the
router's public IPv4 address. With `router = true`, rsr asks the router to forward the port through NAT-PMP or
UPnP, and removes the forwarding when you quit. `rsr live` lists each address and says who can use it.

This does not work on every network. The router may not support NAT-PMP or UPnP, the internet provider may share
one public address between several customers, or a firewall may block the port. In those cases, use a VPN such as
Tailscale or WireGuard, or forward the port by hand in the router's settings. Set `advertise` to give out other
addresses, such as an address on a VPN. Set `router = false` to stop rsr from contacting the router.

If you set a fixed port in `listen`, such as `0.0.0.0:7420`, all of your sessions on this computer share that port.
Each session keeps its own key and join code.

When the host quits `rsr live`, the partner takes over as host and nothing is lost. If the host's connection drops,
the partner tries to reconnect for `grace_seconds` (10 by default) and then takes over. When the first host runs
`rsr live` again, it connects to the new host and receives the updates it missed.

### Security

- All traffic between participants is encrypted with ChaCha20-Poly1305. The keys for each connection are made
  from the session key and a new X25519 key exchange, so someone who obtains the join code later still cannot read
  traffic they recorded earlier. The size and timing of messages are visible on the network.
- Anyone on the same network can connect to the cache's port, but they cannot read or change the session without
  the join code. Each connection starts with a short unencrypted header that names the session's node, so someone
  who watches the network can count the sessions behind a shared port.
- macOS and Windows ask whether to allow incoming connections the first time rsr listens on the network.
- Anyone who has the join code can see the host's network addresses.
- Each participant's copy of the session is stored in `.rsr/local/kvc/<id>/`, and only their own account can read
  it.

### Using a shared server

If your team runs a server, the session can go through a key-value cache on it instead. Any server that speaks
the Redis protocol works, including Redis, Valkey, KeyDB and Dragonfly. rsr also includes its own in-memory server.

```sh
RSR_KV_PASSWORD=… rsr live --serve-kv 0.0.0.0:6379    # on a machine that you can both reach
```

```toml
# .rsr/config.toml
[live]
transport = "kv"

[live.kv]
url = "redis://cache.internal:6379"   # do not put the password here, because this file is committed
push = "end"                          # "never" (the default), "end" or "turn"
```

Put the password in `RSR_KV_PASSWORD`. `RSR_KV_URL` sets the URL for one run and switches that run to the server.
rsr's own server keeps sessions in memory only while it runs, and it refuses to listen beyond the local machine
without a password. The connection to the server is not encrypted, so use a private network or an SSH tunnel.

## With ccc

When [ccc](https://github.com/colwill/ccc) 2.0.0 or later is on your PATH or in `~/.local/bin`, rsr uses it
automatically. `rsr status` shows whether rsr found it.

- The change brief includes ccc's impact analysis. It lists each changed function and the tests that reach it, the
  smallest set of tests to run, and dependency changes with their known advisories. Untested functions, SAST
  findings on changed lines and vulnerable dependencies become risk flags.
- Each audited hunk shows the functions it changes, whether a test reaches them, and any findings on its lines.
- rsr offers to import the Claude Code and Copilot prompts that ccc links to the change.
- `rsr verify` runs ccc again when the same version is installed, and fails if the result differs. Advisories are
  left out of this comparison because they change over time. A teammate without ccc can still verify the rest of
  the brief.

To turn ccc off, set `mode = "off"` under `[ccc]` in `.rsr/config.toml`, or set `RSR_CCC=off` for one run.
`mode = "on"` makes ccc required, and `RSR_CCC=/path/to/ccc` chooses which binary to use.

## Where records are kept

rsr keeps the records of each change in a separate git repository, which this README calls the records repository.
The records are the intent, the ledger of prompts, replies and tool calls, the change brief, the audits, the
decisions, the sign-offs and `PR.md`. rsr does not write them to the project's own repository. If no records
repository is set, plain `rsr` and `rsr live` ask for one, and every other command stops with an error.

```sh
rsr init --records git@github.com:acme/payments-records.git
```

This adds a `[records]` table to `.rsr/config.toml`. Commit that file so that your whole team uses the same records
repository.

```toml
[records]
url = "git@github.com:acme/payments-records.git"
repo_id = "rsr-3f9c2a71"   # created by rsr init. One records repository can serve several code repositories
branch = "main"
```

- `.rsr/config.toml` and `.rsr/keys/` stay in the code repository. The keys stay there so that adding a key goes
  through code review, and someone who can write to the records repository cannot add their own key.
- `changes/` and `decisions/` move to the folder named by `repo_id` in the records repository. Each clone keeps a
  copy of the records repository in `.rsr/local/records/`.
- Every command fetches the records before it starts, and commits and pushes what it wrote when it ends. If the
  push fails, the commit is pushed with the next command.
- Two engineers can push at the same time without conflicts, because each change writes only its own files.
- If a command cannot fetch the records, it uses your local copy. `rsr verify` fails instead, so that CI never
  checks old records.
- In CI, `RSR_RECORDS_URL` sets the URL for one run, so you can use a URL that contains a token. rsr refuses a URL
  with a password or token in `.rsr/config.toml`. In GitHub Actions, `GITHUB_TOKEN` can only read the repository
  that the workflow runs in, so give the job a deploy key or a GitHub App token for the records repository.

In a live session, the session's records go on their own branch in the records repository,
`live/<repo_id>/<change-id>`, after every update. When everyone has signed off, rsr merges them into the branch set
in `[records]` and later deletes the session's branch.

| Path | Contents |
|---|---|
| `.rsr/config.toml` | Base branch, flag thresholds, audit confidence, agent command, live transport, ccc settings, records repository |
| `.rsr/keys/` | Engineers' public keys, each with the engineer's git name and no email address |
| `<repo_id>/changes/<id>/` in the records repository | One change's intent, ledger, brief, audits, signatures and `PR.md` |
| `<repo_id>/decisions/` in the records repository | Decisions, which are kept after the change that made them |

### What rsr writes to the project's repository

- `.rsr/config.toml`, `.rsr/.gitignore` and your public key in `.rsr/keys/`. Plain `rsr` lists these files and asks
  before it creates them. `rsr init` creates them because you ran it, and then lists what it wrote.
- The public key of each engineer who uses rsr in the repository. rsr asks before it adds a key. A key file holds
  the key, its fingerprint and your git name. It does not hold your email address.
- `.claude/settings.json`, but only if you agree to install the Claude Code hook or run `rsr ledger install-hook`.
- rsr does not commit any of these files. You review them and commit them yourself.
- `rsr live` is the exception. It commits the code from each turn, and the files above, to the session branch. It
  asks before the session starts, as described in
  [What a live session commits and pushes](#what-a-live-session-commits-and-pushes).

The questions default to no. When rsr runs without a terminal and nobody answers, it stops and writes nothing.

### Keeping the records in the project's repository

To keep the records in `.rsr/changes/` and `.rsr/decisions/` in the project's repository, pass
`--force-push-to-project-git-repo` on every command, for example `rsr --force-push-to-project-git-repo status`.
rsr never saves this choice, so it never becomes the default for your team. In this mode you commit the records with
the code, and `rsr live` commits them to the session branch. The Claude Code hook records nothing in this mode,
because the hook's command does not include the flag. Use `rsr ledger import` with the flag after the session
instead.

Repositories that kept their records in `.rsr/` with an older version of rsr need the flag until they move to a
records repository. When you set a records repository, the records in `.rsr/changes/` and `.rsr/decisions/` stay
where they are, and rsr no longer reads them. Move them to the records repository yourself.

### Merging a change

`PR.md` ends with two lines that link the merge commit to the records. Keep them at the end of the merge commit
message. With a squash merge, paste them in yourself. `rsr pr` reminds you to do this.

```
Rsr-Change: chg-7f3a91c2
Rsr-Records: 3b9d0f6a51c2e874…
```

`Rsr-Change` lets `rsr decisions why` find the decisions behind a line of code. `Rsr-Records` is the digest of the
manifest that every engineer signed.

After the merge, run `rsr verify --commit <rev>` in CI on the base branch. It checks that the records have not
changed since everyone signed them, that the commit contains the code that the records describe, and that the
ledger, audits, decisions and sign-offs of each named change are valid. It needs only the merged commit and the
records, so it also works after a squash merge.

## Privacy

Before rsr signs a ledger entry, it removes secrets and private details from it.

- Credentials, including known token formats (AWS, GitHub, GitLab, Slack, Stripe, OpenAI, Anthropic, Google and
  others), private keys, JWTs, passwords in URLs, auth headers, and values assigned to names such as `password`,
  `api_key` or `*_TOKEN`.
- Details of your computer, including paths outside the project, account names, the host name, email addresses,
  and lines of `ps` or `top` output that do not mention the project. Paths inside the project become relative.

This applies to prompts, agent replies, tool calls and their output, whether they come from the hook, an import or
`rsr live`. rsr removes the text without leaving a placeholder, and tells you on screen what it removed.
`rsr verify` scans the ledger again for secrets and home directory paths. Your key signs each entry, and each entry
shows your git name.

rsr also leaves out requests that reach outside the project. It does not record a tool call that reads or changes
files outside the project, or the reply from that turn. It leaves out the whole turn when a prompt names files
outside the project, such as `~/.zshrc` or `../other-repo/`. `rsr ledger note`, `rsr ledger prompt` and `rsr live`
refuse text that names such files.

Your signing key is stored in `~/.config/rsr/identity.json`. Set `RSR_HOME` to keep it somewhere else. The key
shows that the same person signed every entry, but rsr does not check who that person is.

## Development

There is one crate for each subcommand, in [crates/](crates/).

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

To publish a release, push a tag named `vX.Y.Z`. The [release workflow](.github/workflows/rsr-release.yaml) builds
nine targets and uploads them with `SHA256SUMS`.

## Known limits

- Redaction works by matching patterns. A credential in an unknown format, or a file name from outside the project
  in command output, can still get through. If that happens, rotate the credential, because the ledger is kept in
  git history.
- rsr decides whether a request reaches outside the project from the paths in it. It cannot see a program that
  reads other files by itself, such as a script or a build cache. A prompt that contains a pasted stack trace with
  paths such as `~/.cargo` is also left out.
- A partner who joins through git can move the session to git only when the host can also reach the git remote.
- There is no relay server for the cache. Partners on different networks need a router that forwards the port, a
  VPN or a port forwarded by hand. Otherwise the partner joins through git.
- When the router answers neither NAT-PMP nor UPnP, `rsr live` takes about two seconds longer to show the join code.
- Partners must run the same version of rsr to pair through the cache.
- Sessions share a port only when their `listen` settings are written the same way. `0.0.0.0:7420` and
  `[::]:7420` do not share a port, and the second session fails to start.
- A squash merge removes the link that `rsr decisions why` follows, unless the squashed commit message keeps its
  `Rsr-Change:` line.
- `rsr verify --commit` expects a single commit that contains the whole change, such as a squash merge or a merge
  commit. After a rebase merge onto a base that has moved on, the check fails.
- Windows builds are published but have not been tested.
