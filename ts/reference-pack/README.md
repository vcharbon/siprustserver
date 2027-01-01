# The reference pack

The smallest working sample of each thing a pack can state, on the upstream B2BUA and with no
provisioning. Copy from it. The header of each manifest, lane and case file says what that file shows,
and `pack.toml` names them all but `step-cases.ts`, which a run names itself.

`calls/` holds calls that any pack may run, on the numbers and addresses the RFCs reserve for examples.
They cover a call, a hold, early media, forks, digits, raw messages and the media corner cases. The
header of each file describes its call. To write one of your own, read
[Writing a case](../basic-case/README.md).

```sh
just reference-campaign   # its suite: both lanes, and the recorded captures cut and replayed
just reference-capture    # records the captures of capture/ again
just reference-image      # its image, reference-rig:<sha>; the wrapper of it is rigref
```

In an image, `siprig-campaign run --sources /opt/siprig/ts/reference-pack/calls/hold-and-resume.ts`
runs one of the calls on your own lanes.

`capture/third-party/` holds two captures of another project, under the licence its
[PROVENANCE.md](capture/third-party/PROVENANCE.md) states.
