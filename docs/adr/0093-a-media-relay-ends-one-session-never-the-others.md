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
owner holds the media state of its sessions, their ports' endpoints and their inactivity deadlines,
takes their datagrams and sends them.

### 2. One owner a session

A session is with one owner for its life, chosen by its id alone. The number of owners is a setting
of the relay, one by default and in every run on the paused clock. Nothing on the media path is
shared between owners, so nothing there is locked. The control task asks an owner and awaits its
answer; an owner never awaits the control task.

### 3. What waits, waits in its own session's room

A datagram waits at its port, in a room bounded in datagrams and in bytes, and what finds it full is
dropped and counted. It is taken as of its arrival, not of its turn: a backlog older than a statement
teaches a learned side nothing. A port has a few datagrams at once in its owner's queue, which is
taken in order, so the ports are served in turns. A send that cannot be made at once is dropped and
counted. A bind delays commands and no datagram.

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
today.

### 6. The relay knows neither SIP nor the B2BUA

A controller names sessions and states addresses. What a call is, and what a session's end does to
it, is the controller's to decide.

## Consequences

- A relay on the unspecified IP cannot know its own addresses: its host states them, or it is refused.
  An address a translator gives the relay is stated too, or a loop through it is not seen.
- A subnet's broadcast address is taken for a host's, the relay knowing no prefix.
- What a socket still holds as its port is unbound is dropped uncounted.
- A session that is flooded loses its own media. The relay does not end it.
- A panic in the control task or in an owner outside a session's step ends the relay, at the
  next command for the latter: its ports are unbound and its handles answer that it is closed.
