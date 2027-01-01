# The rig is a pluggable base

The capture replay, the campaigns, their store and their site are one tool, **siprig**. It has three
levels. The *base* is this repository's. A *pack* is one product's content, in its image. A
*workspace*, the test bed, belongs to whoever runs the lab. What a workspace can define, a pack defines
in the same way.

- **Manifests are data, and what they run may be in any language.** A name defined twice along pack and
  workspace is refused.
- **Three scopes.** A job is one replay or campaign, a batch is the cells a lane runs between two
  stands of its system, a cell is one case on one lane. Replays and campaigns share one lifecycle.
- **A cell never waits for a record.** It claims what it expects, exports what only its process knows,
  and ends with its call. A *collector* reads the lab and restores what it changed. The base joins
  records to cells on one key. A *judge* answers for all the cells of a scope.
- **An *operation* changes the lab and heals it**, by the inject, heal and probe rules of ADR-0049.
- **Verification lines decide a cell.** Whoever failed to look answers `not checkable`. A check the lane
  says it does not make, and a difference the lane states, decide nothing.
- **A lane is a SIP target and parts**, files that several lanes may share. Collectors run where the
  parts they need exist.
- **On a simulated lane no collector runs per cell**, since a cell is one process on a paused clock. Its
  checks run in that process.
- **The replay is a library.** A product registers its backend double, its simulated system and its
  checks, and builds its own binary.
- **Cells come from any case source.** The base ships two shapes. A product's case vocabulary is its
  pack's.
- **A pack ships no page.** It attaches typed files, and the site draws each kind.
- **Pack and workspace code runs with its owner's rights**, with no sandbox.
- A reference pack runs every one of these in this repository's checks.

Without one base, each product writes its own runner, site, lane files and image, and a slow record
source delays every call.

## Rejected

- **Frontend plug-ins.** The most expensive extension point, and typed attachments cover the need.
- **One runner with the HA tooling.** Its incidents are YAML over a shell library that selects pods.
  Only the rules are shared.
- **Separate kinds for a check and a gatherer.** One collector with its own line does both.
- **A `missing` answer.** Whoever looked says `fail` or `not checkable`.
- **Sharing one product's shape ladder.** Two shapes written here cost less than splitting it.
- **Waiting for records inside the call.** One slow source then delays every cell.
- **Collectors that name the operations they use.** A second layer that orders the work.
- **A lane scope.** A job collector already runs once per file of the part it reads.
- **Delta rules for a campaign cell's headers.** They name differences from a capture's headers, and a
  campaign cell has no capture.
