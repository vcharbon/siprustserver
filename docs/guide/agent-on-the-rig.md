# Test with an AI agent

The test rig has a site. An AI agent can connect to that site, write test calls, run them on
your system and read what each party sent and heard. The agent can be on another machine than
the rig. This page tells you how to start it, what to ask, and how to stop it.

The page uses the image of the reference pack. Its wrapper, the command that starts the site, is
`rigref`, and its system is the reference B2BUA. With your own pack, use the name of your wrapper.

The image is all-in-one: the site, its database, the MCP server and the tools. All that you keep is
in one directory of your machine, the workspace. You choose it. To put it in the repository of
another project, read [Tests for another project](#tests-for-another-project).

## Before you start

You need:

- the image of your pack ([Image kit](../../tooling/siprig/README.md)). In a checkout,
  `just reference-image` builds the image of the reference pack;
- a lane: a file that says where your system listens and where the called party answers
  ([an example with FreeSWITCH](../../ts/foreign-system-example/README.md));
- [Claude Code](https://code.claude.com), or another client that speaks MCP over HTTP.

If you have a workspace, lanes or a pack from an older version, read
[Upgrade the test rig](rig-upgrade.md) first.

Write in the `description` of the lane which numbers your system accepts. The agent reads it. If
it is not there, the agent loses time on calls that your system answers with 404.

## Turn it on

1. Get the wrapper from the image, and put it on your `PATH`.

   ```
   docker run --rm --entrypoint cat reference-rig:<sha> /opt/siprig/image/wrapper > rigref
   chmod +x rigref
   ```

2. Make a workspace, and make it a git repository. The agent keeps its work as commits.

   ```
   rigref init --mcp ~/rig
   cd ~/rig
   git init
   git add .gitignore rig.toml
   git commit -m "the workspace"
   ```

   `--mcp` writes a `rig.toml` that turns on the MCP server. If you have a `rig.toml` already, `init`
   does not change it: add the line `[mcp]` at its end.
3. Start the site. If it was already on, use `rigref restart`.

   ```
   rigref up
   ```

4. Put your lanes in the workspace. A new workspace has only the lane `simulated`, which calls no
   system. These lines copy the lanes of the pack and the files they name.

   ```
   rigref exec cp -r /opt/siprig/pack/lanes /opt/siprig/pack/targets .
   git add rig.toml lanes targets
   git commit -m "the lanes"
   ```

   Change the addresses in the files of your lane if another program uses them.

The first start writes a token in `.siprig/mcp-token`. Only your user can read the file, and git
ignores it. To use another file, write `token_file = "<path>"` below `[mcp]` in `rig.toml`.

**The token is a shell.** The holder of the token can run any command as the user of the site,
with no sandbox. Keep the token private. To change it, delete the file and use
`rigref restart --force`.

`up --lab` gives the site access to docker. The holder of the token then controls docker, thus
the machine. Use `--lab` only when a lane must start its system in a container.

## Reach it from another machine

Leave the site on `127.0.0.1`, its default. From the machine of the agent, open a tunnel. SSH
encrypts the token.

```
ssh -N -L 5175:127.0.0.1:5175 <user>@<machine>
```

## Connect Claude Code

```
claude mcp add --transport http siprig http://127.0.0.1:5175/mcp \
  --header "Authorization: Bearer $(ssh <user>@<machine> cat <workspace>/.siprig/mcp-token)"
```

On the machine of the rig, use `$(cat <workspace>/.siprig/mcp-token)`. Claude Code keeps the token
in its own configuration file.

Then type `/mcp` in Claude Code. `siprig` must show as connected.

## Tests for another project

The tests of a project can be a directory of its repository, here `sip-tests`. The project needs no
other file of the rig.

First get the wrapper: step 1 of [Turn it on](#turn-it-on).

Use the image of the reference pack, or the image of the project's own pack. The image of another
product's pack can limit an agent's own cases to the lanes of that product.

```
cd ~/project
rigref init --mcp sip-tests
cd sip-tests
rigref up --repository
rigref exec cp -r /opt/siprig/pack/lanes /opt/siprig/pack/targets .
git add .
git commit -m "the SIP tests"
claude mcp add --transport http siprig http://127.0.0.1:5175/mcp \
  --header "Authorization: Bearer $(cat .siprig/mcp-token)"
```

Then type `/mcp` in Claude Code. `siprig` must show as connected. Write the lane of your system, and
ask.

`rigref` uses the current directory if it holds a `rig.toml`. From another directory, name the
workspace with `-w <directory>` or `SIPRIG_WORKSPACE`.

**What `--repository` does.** Without it, the container has only the workspace. If the workspace is a
subdirectory, a worktree or a submodule, git does not work there, and the agent cannot commit. `up`
tells you, and names the directories that `--repository` mounts. Read them: the repository can be your
home directory. To give the agent the workspace only, use `git init` in the workspace: its commits then
stay apart from those of the project.

With `--repository`, the container also has the repository that holds the workspace, and the git
directory of a worktree or a submodule. The holder of the token can then change all of that
repository, and the hooks that your own git runs. `restart` keeps the option. After `down`, give it
to `up` again.

The other worktrees of the project are not in the container. Do not use `git worktree prune` there: it
deletes their git records. A repository made with `git clone --shared` or `--reference` keeps objects
in another repository, which the container does not have. Use a full clone.

**The author of the commits.** The container does not have your global git configuration. A commit is
by `siprig <siprig@localhost>`, unless the repository states a name:

```
git config user.name "<name>"
git config user.email "<address>"
```

The hooks of the repository run in the container, with the tools of the image. A hook that needs
another tool stops the commit.

**What the directory holds.**

| Commit | Ignored by git |
|---|---|
| `rig.toml`, `.gitignore` | `pgdata/`, `backups/`: the database |
| `lanes/`, `targets/` | `runs/`, `artifacts/`, `logs/`, `state/`, `locks/`: the results and the logs |
| `cases/`, `campaigns/`: the test cases | `pcaps/`, `inbox/`, `.seeds/`, `census/`: the captures |
| `collectors/`, `judges/`, `operations/`, `parts/`, if you write some | `.siprig/mcp-token`: the token |

If the directory has a `.gitignore`, `init` and each start add the lines it does not have, at its
end. To commit one of these directories, replace its line with the opposite, such as `!/pcaps/`. To
commit a part of one, replace its line with two, such as `/pcaps/*` and `!/pcaps/golden/`.

**Move it or delete it.** First use `rigref down`. Then move the directory, and use `up` in the new
place. The database, the results and the token go with it. The site keeps the full path of each job's
log, thus it does not find the logs of the jobs from before the move: read them in `runs/_jobs/`. To
delete all, delete the directory.

**Two workspaces.** Each has its own container and its own database, and they can be on at the same
time. Give each its own port in `rig.toml`:

```
[site]
port = 5176
```

Then use that port in the URL of the MCP server. In one project, Claude Code permits one server of each
name. Give the second one another name:

```
claude mcp add --transport http siprig-2 http://127.0.0.1:5176/mcp \
  --header "Authorization: Bearer $(cat .siprig/mcp-token)"
```

The database uses no port of the machine. The lanes do: two workspaces do not know about each
other, thus give their lanes different addresses, or do not run them at the same time.

**What is not in the directory.** Docker keeps the image, and the container until `down`. Its `/tmp`
goes with the container. Claude Code keeps the token in its own configuration: `claude mcp remove
siprig`, or the other name you gave, removes it.

## Ask

Ask for the result, in your own words. The agent finds the functions with its own help. Say which
system you test and what you want at the end.

**Find a failure and keep it.**

> Try unusual calls on the system until some fail. Take one failure, find the shortest call that
> still shows it, and save it as a test case. Commit it.

**A call with audio.**

> Make a call where the caller puts the callee on hold and then resumes. Tell me who heard what,
> and when, and give me what each one heard as a file.

The answer names one WAV file for each party. It holds the audio that the party received from your
system, music that the system plays by itself included. It is as long as the call, and it is silent
where the party received nothing, and while digits are sent. Second 2 of the file is second 2 of
the messages. The rig reads G.711. If a party received another codec, or more than ten minutes of
audio, the result says what the file lacks.

**Many runs, and a stop in the middle.**

> I want to know if the length of a call matters. Make calls of 1, 5, 15 and 40 seconds, a few of
> each. Stop the calls of 40 seconds while they are up, and tell me how they ended.

Then check the answer. Ask for the case file, and for the directory of the run: it holds the
messages of each call, and in `media/` the audio, one file for each party (`heard-by-A.wav`) and
one for each stretch of talk. Run the new case on a system without the fault
too. A case that fails on each system shows nothing. Read the reason that the agent gives as an
opinion: the messages are the evidence.

For audio, the lane must state `media = true`. The lane `reference` states `media = false`, because
its system relays no audio, and the parties then stay silent. Write `media = true` in the copy of
your workspace: the parties send their audio directly to each other.

## What the agent can do

| The agent can | Where the result stays |
|---|---|
| Write and run calls, a few or a hundred, on one lane or several | In the session, and in `runs/` |
| Read each message, and measure what each party heard | In the session |
| Start a fuzz job or a campaign | On the site, as a job |
| Read and write files, and commit them | In the workspace, and in its repository with `up --repository` |
| Run any command as the user of the site | Where the command writes |

A session keeps the system of a lane on between two runs, for 4 hours. A session with no call for
8 hours closes. `lane_idle` and `session_idle` below `[mcp]` in `rig.toml` change these times, such as
`lane_idle = "45m"`. If the
agent loses its connection, the session goes on, and the agent finds it again by its name. `restart`
and `down` end each session.

## Stop

| To stop | Do |
|---|---|
| One run, one job, one lane or one session | Ask the agent. |
| A job, without the agent | Use the page of the job on the site. |
| All | `rigref down --force`. It ends each session and each job. |
| The access of the agent | Delete `.siprig/mcp-token`, then `rigref restart --force`. |

Without `--force`, `down` and `restart` refuse while a command of the wrapper runs, such as
`rigref campaign`, or a job that the pack declares busy. They never refuse because of a session of the
agent.

When the agent stops a run, the calls in progress end in less than 10 seconds, with the CANCEL or
the BYE that each party must send. A call that your system did not answer at all stays open: SIP does
not permit a CANCEL before the first response. The result names it.
`rigref down` ends the calls of a run in progress too.

## What it cannot do

- An answer comes in 50 seconds at most. The agent asks again for a longer run, thus a long job
  costs it some calls.
- On a lane that finds its calls by the number dialled, two calls to the same number go one after
  the other. A failed call keeps its number for 32 seconds. Give each call its own number.
- The agent sees your system from the outside: the messages, the audio, and what the lane collects,
  such as a log. It can state a wrong cause for a true failure.
- What is not in a file is lost when the session closes. Tell the agent to save and commit what
  you want to keep.
- The rig is for tests. Do not connect it to a network that carries real calls.
