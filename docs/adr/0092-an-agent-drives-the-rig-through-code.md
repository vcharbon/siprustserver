# An agent drives the rig through code

The site serves an MCP server whose main tool runs TypeScript in a session. The agent writes calls, runs
them, and reads the results as objects that stay in its variables. The code is type-checked first, and
nothing runs when the check fails.

- **The session is named in the call, not by the connection.** A lost connection stops nothing. Only a stop
  does. A call answers within 50 s, since common clients give up at 60 s. Longer code runs on, and a later
  call reads it by its id.
- **A session is a process of its own**, so a restart of the site loses none.
- **`run` is no job.** It opens no row and no history, and it ends with its session. A campaign or a fuzz
  run is a job and outlives the session. A job's set-up costs seconds, for a call of a few hundred
  milliseconds.
- **A session keeps its lanes standing between runs**, and holds a lane's lock only while calls run on it.
- **A stop ends the calls in progress** by the CANCEL, the answer or the BYE each one owes.
- **A case may carry a check in code.** It answers a line of its own beside the others and replaces none.
- **Files are the only way to keep something.** Cases, shapes and lanes are files of the workspace, which the
  agent commits.
- **The token is a shell.** Whoever holds it runs commands as the site's user, with no sandbox (ADR-0060).
  The server is off until the workspace asks for it, and the site stays on loopback.

## Rejected

- **A tool per action.** Each result crosses the agent's context, and a loop over results costs a call per
  item.
- **A job for every long call.** A row and a history for each trial of a case.
- **The MCP Tasks extension.** The server library does not have it, and naming the running code works with
  every client.
- **Holding the HTTP response open.** A client's time limit would cancel the test.
- **A second SIP engine for live calls.** What the agent tries is what a campaign runs.
- **A `save` function.** The file tools do that.
