# The TypeScript side of the test rig

A pnpm workspace that cuts captures into cases, runs campaigns and serves the site. To use the rig, read
[Test with an AI agent](../docs/guide/agent-on-the-rig.md). To write a case, read
[Writing a case](basic-case/README.md). The `description` in each `package.json` says what that package
holds.

```sh
pnpm install
pnpm -r typecheck
pnpm -r test       # the store's suites build and drop databases of their own on a postgres server
```

## Nothing generic knows a deployment

These packages say what crossed the wire and what the RFCs ask of it. What only one platform does, such as
a Call-ID derived from another or a cause it gives a handover, a deployment states through a service
(`corpus/src/deployment/`, and `CasePolicy` in `pipeline/`). The default states nothing, or refuses by
name. It never guesses.

## Rust is the source of truth

A schema of `contracts/` that a Rust crate writes names the Rust file it mirrors. Where the two disagree,
the Rust side is right and the mirror is the bug.

## A workspace that links these packages

Point its own `effect` at the copy installed here, or a schema or an error built on one side is not
recognised on the other:

```yaml
overrides:
  effect: "link:<path to ts>/node_modules/effect"
```

The link resolves once this workspace is installed.
