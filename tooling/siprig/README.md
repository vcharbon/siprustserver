# The image kit

`kit` builds the rig's images. The base image is `siprig:<tag>`, from this repository. A pack's image is
`<name>-rig:<tag>`, from the base one and the pack's `pack.toml`. `kit --help` has the verbs. To use an
image, read [Test with an AI agent](../../docs/guide/agent-on-the-rig.md).

```sh
tooling/siprig/kit base           # siprig:<tag>
tooling/siprig/kit pack <dir>     # <name>-rig:<tag>; a mistake in pack.toml is refused before the build
tooling/siprig/kit tar <dir>      # the image as a file, the wrapper beside it
```

## When a change asks something of a user

[Upgrade the test rig](../../docs/guide/rig-upgrade.md) is where a new version says what it asks of a
workspace, a pack or a program built on the rig. A change that asks something of one adds its entry
there.

## Try the kit

`test/minimal-pack/` is a throwaway pack with one package, one verb and a setup. With the base built:

```sh
cd tooling/siprig
./kit pack test/minimal-pack --tag <t> --base siprig:<tag>
docker run --rm --entrypoint cat minimal-rig:<t> /opt/siprig/image/wrapper > minirig
chmod +x minirig
./minirig init <empty dir> && ./minirig -w <dir> up && ./minirig -w <dir> hello && ./minirig -w <dir> down
```

`up` prints the site's URL. The page there bears the pack's title.
