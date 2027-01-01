# A media relay ends one session, never the others

**Status:** accepted. Applies ADR-0051 §5 (the blast radius of a panic) to the media relay.

**Owner:** `crates/media-relay-core/src/` (the state), `crates/media-relay/src/` (its tasks).

## Context

One flooded port, one port slow to bind or one defect met on one datagram must not cost a relay's
other calls their media, and the media path has to use several cores without a lock.

## Decision

### 1. Two roles

The control task holds the directory: which session has which port pair, its name, its keys, where
its notices go. It takes the commands in order, binds and unbinds the ports, and sees no datagram. A
media owner holds its sessions' media state, their ports' endpoints and their inactivity deadlines.
Each port has one task, its owner's: it receives a datagram, has the owner decide it, sends it, and
then receives the next. Nothing reads ahead of it.

### 2. One owner a session

A session is with one owner for its life, chosen by its id alone. The relay's setting of owners is
one by default and in every run on the paused clock. Nothing on the media path is
shared between owners. An owner's state is in a thread-local of one thread, where its own task and
its ports' tasks change it in steps that do not await, so nothing there is locked. That thread is
the owner's own, its runtime read by the process's poll watchdog, or the caller's when the caller's
runtime has one thread, as the paused clock's has.
The control task asks an owner and awaits its answer; an owner never awaits the control task.

### 3. What waits, waits in its own session's room

A datagram waits at its port, unread, and costs no other port its place. On real UDP it waits in the
socket, whose receive buffer the relay sets: 64 KiB as Linux grants it, provisional. The kernel
charges bytes, not datagrams, and 2 to 4 KiB for a packet on a network card: 16 to 30 wait, some 0.3
to 0.6 s of one G.711 stream. So an overloaded relay is late by that much at most, and by 128
datagrams more after statements (below), and a thread held for 100 ms loses none of it. A host whose
`net.core.rmem_max` is below 32 KiB grants less. The size is for one audio stream a side: a
burst of video of more than about sixteen packets may lose its end. What
finds no room is dropped by the kernel and counted among the datagrams overflowed, the one sign of
an overload. A network that queues in the process bounds a port in datagrams and in bytes.

A port takes at most sixteen datagrams in a row, then its owner's other ports have their turn. Its
task alone sends what it received, so a stream leaves in its order. A send that cannot be made at
once is dropped and counted. A bind delays no datagram.

A socket does not say when a datagram arrived. So what waits at a side's ports is decided before a
statement of its far address takes effect, and what waits at a session's before its inactivity
notice is raised: the datagram a port's task has in hand first, then no more than the socket holds.
The task sends them in its turns, before it receives again. However many statements come, a port has at most 128 such datagrams to send: one past them is
dropped and counted, never judged by the newer statement. Once a statement that moves or closes a
side is answered, nothing leaves for the address before: what was still to be sent there is dropped
and counted. A command queued acts before a datagram that arrives behind it, but one a socket got while
a statement was on its way is taken for older.

### 4. A panic ends one session

Each step made for a session, its commands, its datagrams, its deadline, its binds, runs inside a
boundary. A panic there ends that session: its state is not read again, its ports are freed, its
controller is told that it is gone, and it is counted. So does a port that receives no
more. The pair whose bind panicked is handed out after the others. A bind refused for another reason
than a port taken is answered at once.

A session holds, from its opening, the place of its gone notice in the channel to the controller: none
is lost, and a controller that reads none is in the end refused new sessions. An inactivity notice
is dropped and counted when as many as the range's pairs wait unread.

### 5. The order of a datagram's steps

Port, the source of a side whose source is stated, authentication and the replay window, learning,
activity, forwarding. An address learned as one stated is never the relay's own, the unspecified
one, a multicast or broadcast one, or on port 0. The one exception closes a side. A datagram refused at a step changes nothing a later one owns. A wrong
source is dropped before any cipher, so a flood from elsewhere costs a stated side a comparison; one
from the stated address, or at a learned side, costs four tags a datagram at most.

A datagram that leaves protected is sealed in the step that sends it, not in the one that decides
it: what waits holds the plain bytes and the epoch of the side's keys, and is never sealed under the
keys of another epoch. Each key of the relay's own opens one context. Under
it a source keeps its index until the key goes. One that starts its numbers again under its SSRC goes
on from the highest sent, in a header rewritten for that alone, once the next number confirms it and
what it was has been silent 100 ms (provisional). Until then its datagrams are dropped, and none is
held. Of two sources in turns under one SSRC, the first alone is sent.

A party's key keeps its context for the session's life, 32 of them a side (provisional), so a
recording is refused after any renewal or move. Stated limits:

- A party that moves, keeps its key and starts its rollover counters again is not heard once it was
  past its first rollover: RFC 4568 §7.1.4 has it change its key.
- A loss of 2^15 packets of a source leaves it unheard until its counters start again under a new key.
- A source that starts again fewer than 100 numbers behind where it was is refused until it passes
  the highest sent.
- A learned secured side has no window: it follows each newest authentic datagram. One who delivers
  the party's datagrams before the party does receives what is sent to it, sealed, until the next.
- Receiver reports cross as they are, so toward a renumbered source they name the numbers it left
  under.

### 6. The relay knows neither SIP nor the B2BUA

A controller names sessions and states addresses. What a session's end does to a call is its own to
decide.

### 7. The relay draws its own keys

The control task draws from the operating system a key for each suite a side is asked under, at its
opening and at each renewal. An opening repeated is answered the same keys, and refused if it asks
other suites, or comes under another name of the same id. A statement gives the key of ours it names:
it is compared with the grant and never used, so one of a relay started again, or of an earlier
session of the name, is refused. So is a party that states a key of the relay's.

What waits at a side's ports as its keys are renewed is decided under those it had; then what was
not sent toward it is dropped and counted. Once a renewal is answered, no datagram is handed to the
network under a key the side had.

## Consequences

- A relay on the unspecified IP is stated its own addresses, or is refused. One a translator gives it
  is stated too, else a loop is not seen.
- A subnet's broadcast address is taken for a host's.
- What a socket still holds as its port is unbound is read and counted.
- Where the network says no arrival, activity is dated by the read.
- No datagram is too long for the cipher: a port's receive buffer, 64 KiB, is the bound.
- Where neither side is secured no byte is read, so RTCP on a shared port is counted as RTP.
- An owner that does not start, or that a panic outside a session's step ends, ends the relay: every
  session is told gone, the ports are unbound, the handles answer closed. A panic in the control task
  ends it too, its ports unbound.
