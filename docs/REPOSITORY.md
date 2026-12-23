# Git handoff and release workflow

[Home](../README.md) · [Contributing](../CONTRIBUTING.md) · [Security](../SECURITY.md) · [Release notes](../CHANGELOG.md)

## Publish the repository for the first time

The repository archive contains a working tree and a minimal hidden `.git` directory. It starts with one local commit on `main`, no configured remote, no tags and no inherited project history. Extract it into an empty directory on Linux. Preserve dotfiles and executable bits.

```bash
tar -xzf ZenWatchtower-0.3.0-repository.tar.gz
cd ZenWatchtower
git status --short --branch
git log -1 --format=fuller
git remote -v
git fsck --full --strict
sha256sum --quiet -c SHA256SUMS
```

Expect a clean branch named `main`, a single import commit and no output from the remote listing. The placeholder author is `ZenWatchtower <zenwatchtower@localhost>`. If you want personal attribution, configure your Git identity and run the following **before the first push**. This changes the commit ID.

```bash
git commit --amend --reset-author --no-edit
```

Create an empty private repository at your chosen host. Leave automatic README, licence and ignore-file generation off. Replace the sample SSH URL with the URL assigned by that host.

```bash
git remote add origin git@github.com:YOUR-ACCOUNT/ZenWatchtower.git
git remote -v
git push -u origin main
git rev-parse HEAD
git ls-remote origin refs/heads/main
```

Check that the two commit IDs match. If the destination already has commits, inspect its contents and use an empty destination or reconcile the histories deliberately. Do not force-push over existing work.

## Prepare a clean install tree

Use a reviewed commit from a trusted source. The command below exports only committed files and preserves executable bits. Run the integrity check in the exported directory. The [installer](../bin/install) expects the source tree, including scripts, templates and the lock file.

```bash
git status --short
python3.12 tools/manifest.py
git archive --format=tar.gz --prefix=ZenWatchtower/ -o ../ZenWatchtower-0.3.0-source.tar.gz HEAD
stage=$(mktemp -d)
tar -xzf ../ZenWatchtower-0.3.0-source.tar.gz -C "$stage"
(cd "$stage/ZenWatchtower" && sha256sum --quiet -c SHA256SUMS)
```

Transfer this smaller source export to the staging appliance over an approved channel and follow [the deployment guide](01-SPARK.md). Keep the original repository archive for Git work. A clean export has no Git history and can still be checked with `sha256sum`.

## Release checklist

1. Review the diff, new files, executable modes and any changes to permissions or external destinations. Confirm that examples and screenshots contain only synthetic information.
2. Update the version references and [release notes](../CHANGELOG.md) for a runtime change. Document data migration, rollback and any operator action. Follow the [test workflow](../CONTRIBUTING.md).
3. From a fresh checkout, validate the manifest, run the suite and record platform, versions, failures and skips. Repeat the relevant [site acceptance checks](04-OPERATIONS.md#commissioning-acceptance-gates).
4. Select the reviewed commit for the release. Apply an annotated or signed tag under the owning team's release policy. Record the model revision and resolved container digests separately from the source export.
5. Produce a clean export, verify it after extraction and authenticate its digest through a trusted channel. Keep operational backups and credential recovery material separate.

The source release supplied no project licence. Decide on distribution terms and review dependency, container and model terms before public distribution.
