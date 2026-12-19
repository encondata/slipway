# Slipway release checklist

## Before merging

- [ ] Review [Verify Slipway](../.github/workflows/verify.yml). It runs pytest on Python 3.12 at
  the minimum direct dependency versions and on 3.13 with the image pins. PostgreSQL 17 checks
  use a disposable database. Never set `SLIPWAY_TEST_DATABASE_URL` to an installation database.
  The fixtures drop tables.
- [ ] For a dependency refresh, run Verify Slipway manually with **Generate a candidate Linux
  dependency lock for review** selected and download `candidate-linux-requirements`. You can
  also run `sh scripts/lock-linux.sh` locally with uv installed. Both compare amd64 and arm64
  resolutions. Review the diff and submit `requirements-linux.txt` with any `pyproject.toml`
  changes in a pull request so the full suite and both image builds use the new pins.
  ESXi uses the separate `requirements-esxi.txt` hashes.
- [ ] Require a single Alembic head and unique revision IDs. Test upgrades from both an empty
  database and a restored copy of the previous release. Verify `alembic check` on each.
- [ ] Build the production image and run `sh scripts/check-image.sh IMAGE linux/amd64` and the
  equivalent arm64 check, each with the corresponding image. This starts a private PostgreSQL,
  runs the normal entrypoint, checks health and the schema, then removes both containers.
- [ ] On staging, try an interrupted server move and an instance migration where stopping the old
  release fails. Confirm the old server stays paused while a second active copy is possible and
  that a failed stop cannot lead to copying live data. Check the deployment log before retrying.

## Revision 0016 and HackSpaceLabs branches

Main's `0016` adds `instances.image`. The experimental SSO and Suite UI branches used the same
ID for session columns. A database on that history needs a separate transition. Slipway stops
before advancing it. Keep the original branch running, make a full backup and test on a copy.
Do not stamp it as main's `0016`.

For a return to main from the original SSO revision, use that branch's own migration code on
the copy to downgrade to the common `0015`. This signs out OIDC sessions and removes the extra
session columns. Then run main's upgrade and schema check. If later changes already ran on
the incompatible database, restore the pre-switch backup first. Before integrating SSO, give
its migration a new revision following the then-current main head and test both histories.
Do not renumber shipped main migrations.

## Before deploying

- [ ] Back up PostgreSQL, the files directory, `.env` and any Compose override together. Verify
  the backup is readable and store the encryption key separately. Review the target commit and
  ensure no deployment or move is active.
- [ ] Follow [Updates and recovery](updates.md). After startup, verify `/api/v1/health`, sign-in,
  a representative deployment, a stored snapshot and the expected listening address. If startup
  fails, check the rollback status before manually restoring a backup.

---

## Historical checklist for data safety and environments (PR #7)

The following steps and revision numbers only apply to that historical release.

This release takes Tower's Slipway from `main` (migration 0006) to `sirdar`: the app manifest (0007), data safety (0008) and environments (0009). The container applies migrations itself when it starts, so the database backup in step 2 is the way back.

## 1. ServerSherpa first (BaseCampV3, branch `slipway-manifest`)

- [ ] Commit and push the phase 3 changes on `slipway-manifest`: `slipway.yml`, `deploy/stack/ss-stack`, `deploy/stack/env.example`, `deploy/tests/test_ss_stack.py`, and the new `deploy/stack/test-server-role.sh`. Its deploy tests pass (251).
- [ ] Decide which branch the Tower instances deploy. Slipway reads `slipway.yml` from the instance's own branch, so an instance on BaseCampV3's `main` gets the data features only after `slipway-manifest` is merged there.

## 2. Back up Slipway on Tower

In `/mnt/user/slipway`:

```bash
docker compose exec -T db pg_dump -U slipway -Fc slipway > /mnt/user/slipway/slipway-before-0009.dump
```

- [ ] The dump file is not empty.
- [ ] `.env` has `SLIPWAY_ENCRYPTION_KEY` set. Stored snapshots are encrypted with it; keep a copy of it with the dump.

## 3. Ship

- [ ] Push `sirdar` and merge PR #7 into `main`.
- [ ] Run the installer on Tower. It also creates `data/files` (owned by uid 10001, mode 700) for stored snapshots.

```bash
curl -fsSL https://raw.githubusercontent.com/encondata/slipway/main/install.sh | bash
```

- [ ] `docker compose logs slipway | grep -i "running upgrade"` lists 0006 -> 0007, 0007 -> 0008 and 0008 -> 0009.
- [ ] Sign in. The Hosts page shows the old "environment" values under **Label**. Instances and their deploys look as before.

## 4. Settings for environments

- [ ] Settings -> Integrations -> Switchyard: set **Traffic address** (where Switchyard serves the sites, such as its LAN IP). Without it, the post-switch check is skipped with a warning.
- [ ] The Switchyard API key has `hosts.list`, `hosts.get`, `hosts.create`, `hosts.update`, `hosts.delete`, `config.preview` and `config.apply`.
- [ ] Optional: Settings -> Integrations -> Cloudflare: zone, public IP, and a token limited to that zone with Zone DNS Edit and Zone Read. Use a test zone first.
- [ ] Hosts that will run slots: if a host has more than one network, set its **LAN address** to the address it reaches the data server from.

## 5. Phase 2 checks on a real host

Deploy BaseCampV3 `slipway-manifest` twice, then:

- [ ] Back up now
- [ ] take a snapshot
- [ ] reset from it
- [ ] roll back a commit with a failing migration
- [ ] download it with a passphrase and import it into a second Slipway
- [ ] seed a new instance from it
- [ ] Start over after a failed first deploy
- [ ] an instance with `STACK_EXTERNAL_DATA=1` shows its data lives outside the host, and still backs up

After each, a user signs in with their own password and 2FA.

## 6. Phase 3 checks on real hosts

Three LAN hosts with pinned keys (blue, green, data), Switchyard with a traffic address, Cloudflare with a test zone:

- [ ] Create `uat` as Blue/Green with DNS and `tls_mode auto`. The chain deploys the data server (its DNS records and `spaces` host appear), then blue, activates blue and adds the starter content. Back up now carries the environment's identity keys.
- [ ] Deploy a commit with an expand migration to green while blue serves, then activate green. The same session and 2FA still work.
- [ ] Switch back (while a Back up now runs) and forward again. Switch back once more and deploy a fix to green: the lag check refuses it until confirmed.
- [ ] Deploy a commit whose migration fails to the idle slot, then Discard it (nothing restored). Repeat and Roll back instead (both slots stop; the failed one stays stale).
- [ ] Restore a backup (both slots stopped; the lead slot migrated and started before the job ends). Make the lead slot's start fail once and see the job fail and hold. Take a snapshot and seed a second environment from it.
- [ ] Remove green, add it on another host with the data server updated, and deploy to it.
- [ ] Stop Switchyard during an Activate (the names are put back), then Resolve.
- [ ] Delete `uat`: only the records and hosts Slipway made are gone; volumes and backups stay on the data host.
- [ ] A standalone ServerSherpa instance on one of the hosts deploys and publishes as before throughout.
- [ ] Restart Slipway during the chain (after the data server deploy's `finish`): the environment page shows the notice, and its button continues the chain.

## If it goes wrong

The old code can't run on the new schema (0009 renames the host column), so go back with both the code and the database:

```bash
cd /mnt/user/slipway && docker compose stop slipway
```

```bash
docker compose exec -T db pg_restore -U slipway -d slipway --clean --if-exists < /mnt/user/slipway/slipway-before-0009.dump
```

```bash
git checkout -q -f 13b1954 && docker compose up -d --build
```

`13b1954` is `main` before this release. Snapshots stored after the upgrade stay in `data/files`, but the old code doesn't read them.
