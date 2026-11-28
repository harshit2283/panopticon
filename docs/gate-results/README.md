# Lab gate results

One file per lab VM per gated commit, named `<sha>-<kernel>.md`: the full
commit SHA the gate ran on and the VM's `uname -r` (for example
`0123abcd...-5.15.0-130-generic.md`). Each file is the `summary.md` that
`tests/lab/gate.sh` wrote for that VM, unedited, so a reader can check a
dated claim in `docs/CURRENT-STATE.md` against it.

To produce one, inside a provisioned lab VM (`tests/lab/provision.sh`) at a
clean checkout of the commit:

```bash
tests/lab/gate.sh -b /tmp/gate/art /tmp/gate/out
cp /tmp/gate/out/summary.md "docs/gate-results/$(git rev-parse HEAD)-$(uname -r).md"
```

A summary that says NOT A GATE RESULT (artifacts not built with `-b` from
the same clean commit, or uncommitted changes) is not committed. The gate kernels and the pass/fail rules are described in
`docs/CURRENT-STATE.md`, "The lab gate". Lab runs before `gate.sh` existed
(up to and including 2026-11-28) were manual and have no file here.
