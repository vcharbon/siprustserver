# A media relay ends one session, never the others

**Status:** accepted. Applies ADR-0051 §5 (the blast radius of a panic) to the media relay.

**Owner:** `crates/media-relay-core/src/` (the state), `crates/media-relay/src/` (its tasks).

## Context

A relay carries many calls. One flooded port, one port slow to bind or one defect met on one
datagram must not cost the other calls their media, and the media path has to use several cores
without a lock.

## Decision

### 1. Two roles

The control task holds the directory: which session has which port pair, its name, where its notices
go. It takes the commands in order and binds and unbinds the ports. It sees no datagram. A media
owner holds the media state of its sessions, their ports' endpoints and their inactivity deadlines.
Each port has one task, its owner's: it receives a datagram, has the owner decide it, sends it, and
then receives the next. Nothing reads ahead of it.

### 2. One owner a session

A session is with one owner for its life, chosen by its id alone. The number of owners is a setting
of the relay, one by default and in every run on the paused clock. Nothing on the media path is
shared between owners. An owner's state is in a thread-local of one thread, where its own task and
its ports' tasks change it in steps that do not await, so nothing there is locked. That thread is
the owner's own, with a current-thread runtime the process's poll watchdog reads, or the caller's
when the caller's runtime has one thread, as the paused clock's has. The tasks are the same in both.
The control task asks an owner and awaits its answer; an owner never awaits the control task.

### 3. What waits, waits in its own session's room

A datagram waits at its port, unread, and costs no other port its place. On real UDP it waits in the
socket, whose receive buffer the relay sets: 64 KiB as Linux grants it, provisional. The kernel
charges bytes, not datagrams, and 2 to 4 KiB for a small packet on a network card: 16 to 30 wait,
some 0.3 to 0.6 s of one G.711 stream, more on the loopback. So an overloaded relay is late by that
much at most, and by 128 datagrams more after statements (below), and a thread held for 100 ms loses
none of it. A host whose `net.core.rmem_max` is below 32 KiB grants less. The size is for one audio
stream a side, which is all the engine anchors. Video is not: a packet of 1,200 bytes costs 2 to 4
KiB too, and a burst of more than about sixteen loses its end when the relay reads none of it
meanwhile. What finds no room is dropped by the kernel and counted among the datagrams overflowed,
which is where an operator sees an overload: the delay before it has no counter. A network that
queues in the process bounds a port in datagrams and in bytes.

A port takes at most sixteen datagrams in a row, then its owner's other ports have their turn. Its
task alone sends what it received, so a stream leaves in its order. A send that cannot be made at
once is dropped and counted. A bind delays commands and no datagram.

A socket does not say when a datagram arrived. So what waits at a side's ports is decided before a
statement of its far address takes effect, under the address before, and what waits at the ports of
a session is decided before its inactivity notice is raised: the datagram a port's task has in hand
first, then no more than the socket can hold. The task sends them in its turns, before it receives
again. However many statements come, a port has at most 128 such datagrams to send, what the socket
holds of the smallest: one past them is dropped and counted, never judged by the newer statement.
Once a statement that moves or closes a side is answered, nothing leaves for the address before:
what was still to be sent there is dropped and counted, and a datagram not yet decided goes by the
new one. A command queued acts before a datagram that arrives behind it, but one a socket got while
a statement was on its way is taken for older.

### 4. A panic ends one session

Each step made for a session, its commands, its datagrams, its deadline, its binds, runs inside a
boundary. A panic there ends that session: its state is dropped and not read again, its ports are
freed, its controller is told that it is gone, and it is counted. So does a port that receives no
more: a session with a deaf port is not kept. The pair whose bind panicked is handed out after the
others. A bind refused for another reason than a port taken is answered at once.

A session holds, from its opening, the place of its gone notice in the channel to the controller. So
that notice is not lost, and a controller that reads none is in the end refused new sessions. An
inactivity notice has no such place: it is dropped and counted when as many as the range has pairs
wait unread.

### 5. The order of a datagram's steps

Port, authentication, source and learning, activity, forwarding. One rule says which addresses the
relay sends to, for a source learned as for an address stated: never its own, the unspecified one, a
multicast or broadcast one, or port 0. The one exception closes a side. A datagram refused at a step
changes nothing a later one owns: none that fails its authentication may teach the relay a source or
keep a session alive. The core takes the datagram's bytes for that step, which passes every datagram
today. A datagram that leaves protected is protected after the verdict and before its send, by the
same task, under keys its session holds.

### 6. The relay knows neither SIP nor the B2BUA

A controller names sessions and states addresses. What a call is, and what a session's end does to
it, is the controller's to decide.

## Consequences

- A relay on the unspecified IP cannot know its own addresses: its host states them, or it is refused.
  An address a translator gives the relay is stated too, or a loop through it is not seen.
- A subnet's broadcast address is taken for a host's, the relay knowing no prefix.
- What a socket still holds as its port is unbound is read and counted.
- On a network that says no arrival, activity is dated by the read, late by the wait in the socket.
- A session that is flooded loses its own media. The relay does not end it.
- An owner that does not start, or that a panic outside a session's step ends, ends the relay at
  once: every session is told gone, the ports are unbound and the handles answer that it is closed.
- A panic in the control task ends the relay, its ports unbound.
