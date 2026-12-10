# Release checklist

The first public release of Ortam is tagged only when every item below is checked. Each item names the command or the file that shows it. "The release commit" is the commit that gets the tag.

## Documentation

- [ ] No pending marker is left. This command prints nothing:

  ```console
  $ git grep -n '<!-- pending:' -- . ':!docs/release-checklist.md'
  ```

- [ ] Every item under "Not in this release" in the [contract](contract.md#not-in-this-release) is still not built, and nothing that is built is missing from the contract.
- [ ] The [Qualification Ledger](architecture.md#qualification-ledger) names the receipts of the release commit, and [layouts](operations/layouts.md) names the receipt of each supported layout.
- [ ] `python3 .github/scripts/check-links.py` passes.

## Code

- [ ] CI is green on the release commit: the build, the tests, the static guest, `clippy` with Rust 1.89, `shellcheck`, the vendored `russh` check, the marker object check, the link check and the migration check.
- [ ] A release that changes the node's VM records keeps running VMs working across the node's upgrade, or its upgrade refuses while VMs run on that server ([Upgrade](operations/upgrade.md#before-you-start)).
- [ ] `cargo audit` reports nothing, or every advisory it reports is listed in [`.github/audit-ignore`](../.github/audit-ignore) with a reason.
- [ ] No private detail is in the tree as it will be published, receipts included. This command ends with "can be published":

  ```console
  $ .github/publish/export.sh --check <release commit>
  ```

## Bare metal

The qualified commit is the release's product: the release commit differs from it only in the files named below. Each run is at the qualified commit, or at an earlier candidate whose product differs from it only by changes the [Qualification Ledger](architecture.md#qualification-ledger) names; then every item those changes touch runs again at the qualified commit, or at one that differs from it only in tests, which the Ledger names too. After the qualified commit only the documentation (`docs/`, `README.md`) and the tooling around the product (`.github/publish/`, `qualification/`, `spike/`) may change (`git diff --stat <qualified commit> <release commit> -- . ':!docs' ':!README.md' ':!.github/publish' ':!qualification' ':!spike'` prints nothing). Each receipt is committed under [`docs/evidence/`](evidence/README.md).

- [ ] `spike/exp14_vertical_slice_2node.py`: every gate passes.
- [ ] `spike/exp16_restore_drill.py`: every item passes.
- [ ] `spike/exp40_disks.py g1`: gate G1 of [ADR 0025](decisions/0025-local-disks-and-captures.md) passes (`g1_gate`: 47 disks at 300 IOPS and one more whose upload is held up), and so does the heavy-writer gate (`heavy_gate` with `adr_scale: true`: `--disks 47 --heavy 1 --sandwich`).
- [ ] The restore drill passes with the garbage collection loop on. Today the drill turns the loop off (`--gc-interval-secs 0`), so this needs a run with it on.
- [ ] Across machines, the qualification's items pass: layout 3 (Control apart) and layout 2 (a second server joining); N, what a Sandbox reaches on other machines (its connections to Control's internal port and to a server's `:9101` are dropped); the `403` of a node's certificate used for another node; an SSH key's removal pushed to a session on another machine; and P, a network partition between the servers of layout 2. The `exp14` gates are not repeated across machines: they run their nodes and Control on one host, and these items cover what crosses a network between machines.
- [ ] The release qualification passes: every item is covered by a receipt, at such a commit, and each fact under `unexpected` or judged by a person is explained or fixed. Its plan and scripts land with the qualification branch before the release. Its items: install of layout 3 and layout 1 on fresh machines, with the partition taken out of the delivered RAID and the volume group wiped (A, H); a second server joining, layout 2, and Sandboxes moving between servers from storage (B); the bucket policy on Hetzner (G); an upgrade with Sandboxes, an SSH session and an Execution running (D); a server reboot (F); VS Code in a Sandbox over the SSH tunnel (E; an agent CLI's task needs a person's credentials and is not covered); disaster recovery onto a machine that never held an install (C).
- [ ] A person who did not write the installer installs Ortam on a fresh Ubuntu 24.04 server by following the documentation and nothing else, and creates, starts and connects to a Sandbox. What they had to ask or guess is fixed in the documentation.

## Base image and kernel

- [ ] The base image and the kernel are built from the release's code with `images/build-*.sh`, and their manifests are `deploy/artifacts/base.json` and `kernel.json` in the release commit.
- [ ] A second build from another checkout path gives the same raw SHA-256 for both ([check a release's images](operations/platform-artifacts.md#check-a-releases-images)), and the receipt is committed.
- [ ] Both archives are the ones `deploy/artifacts/` pins: `.github/publish/release-assets.py <base archive>.img.zst <kernel archive>.img.zst` passes.

## Publication

The public repository starts as one commit with no history, made public at once. The scripts push nothing and create no remote.

In a checkout of the private repository:

1. [ ] Check that [`docs/evidence/README.md`](evidence/README.md) says that receipts name commits of the private history, and that the first public commit has the files of the release commit with lab names in the receipts replaced by labels. The release commit is the commit after the qualification's docs. Check the Code items above on it again: CI must be green on it, and step 3 runs the checks a script can run.
2. [ ] Export it, with the repository and the tag (vX.Y.Z) it will be published under, and read the output:

   ```console
   $ .github/publish/export.sh --repository <owner>/<repository> --tag <vX.Y.Z> \
       <release commit> <directory outside the checkout>
   ```

   `<directory>` must not exist. It gets `ortam`, a repository with one commit on `main`, and `export-record.txt`, which stays private: the source commit and tree, the published commit and tree, and every replacement made. The export replaces the lab addresses, host names and account names that `.github/publish/labels.tsv` lists, in `docs/evidence/` only. It writes `https://github.com/<owner>/<repository>/releases/download/<vX.Y.Z>` into `deploy/artifacts/url`. It fails if a listed value or another private detail is left anywhere, if `docs/evidence/` holds anything but plain JSON receipts and its README, or if any file differs from the release commit other than by those changes. The author is the placeholder "The Ortam Authors <authors@ortam.invalid>"; `--author-email` changes it.
3. [ ] Write the release notes, then check everything once more and stage the assets, and read the output:

   ```console
   $ .github/publish/release-check.sh --notes <release notes>.md --record <directory>/export-record.txt \
       --stage <staging directory> <release commit> <base archive>.img.zst <kernel archive>.img.zst
   ```

   On the release commit's tree, in a temporary checkout and not the working tree, it runs the pending marker `git grep` above, `check-links.py`, `export.sh --check`, the tests of `.github/publish`, `deploy` and `images`, and `vendor/russh/verify.py`; Cargo, `clippy`, `cargo audit`, `shellcheck` and CI's other checks it leaves to CI. It refuses release notes with a placeholder (`<vX.Y.Z>`, `<owner>`) or a private detail, checked as the export checks the tree. It copies the two archives into `<staging directory>`, which must not exist and must be outside the checkout, checks the copies with `release-assets.py` against the release commit's pins, and adds `SHA256SUMS` and the checked notes. Last it prints the `gh release create` command of step 7, built from `export-record.txt`.

The owner then:

4. [ ] Creates the public repository on GitHub, empty (no README, license or `.gitignore`), and pushes exactly that commit: `git -C <directory>/ortam push <repository URL> main`.
5. [ ] Enables private vulnerability reporting (Settings, Advanced Security), which GitHub offers for public repositories. [`SECURITY.md`](../SECURITY.md) sends reporters there.
6. [ ] Checks that the Private details workflow passed on the push. From then on it runs `export.sh --check` on every commit that each push or pull request brings.
7. [ ] Creates the release, which makes the tag on GitHub at the exported commit, and uploads the two archives, with the command step 3 printed: `gh release create <tag> --repo github.com/<owner>/<repository> --target <published_commit> --title <tag> --notes-file <release notes>.md <base archive>.img.zst <kernel archive>.img.zst`, with `published_commit` from `export-record.txt`. A tag made locally could carry the owner's name and e-mail address. Then `.github/publish/release-check.sh --verify-published <directory>/export-record.txt`, in the private checkout or in `<directory>/ortam`, checks with `gh` that the tag is a plain tag on `published_commit`, that the release is not a draft, and that its assets are exactly the two pinned archives.
8. [ ] Checks the download without signing in, in `<directory>/ortam`: `.github/publish/release-assets.py --download`. Then installs layout 1 on a fresh server by [install](operations/install.md), with setup's default download location (no `--artifacts-url`).
