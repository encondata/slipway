"""Pointing an instance at another repository (its fork), keeping its folder, data and settings: the API, the
deploy that follows, the retry and migrate refusals in between, and the edit page."""

from __future__ import annotations

import uuid
from datetime import timedelta

from sqlalchemy import select

from slipway.db.base import utcnow
from slipway.db.session import get_sessionmaker
from slipway.models import AuditEvent, Deployment, Host, Instance, Repository
from slipway.services import deployer, migrate
from tests.test_deployer import SHA, FakeGitHub, FakeRemote, _connect

UPSTREAM_ID, FORK_ID = 455229168, 777001
OLD_SHA = "f" * 40


async def _seed(*, deployed: bool = True, failed: bool = False, active: bool = False, **fields) -> dict[str, uuid.UUID]:
    """A compose instance of immich-app/immich, deployed (with a failed deploy after, or one running), and a fork."""
    async with get_sessionmaker()() as db:
        host = Host(name="tower", hostname="10.0.0.1", username="deploy", host_key="ssh-ed25519 AAAA", metrics={})
        upstream = Repository(github_id=UPSTREAM_ID, full_name="immich-app/immich", owner="immich-app", name="immich",
                              html_url="https://github.com/immich-app/immich", default_branch="main",
                              detected_config={"compose_file": "docker/docker-compose.yml"})
        fork = Repository(github_id=FORK_ID, full_name="me/immich", owner="me", name="immich",
                          html_url="https://github.com/me/immich", default_branch="trunk",
                          detected_config={"compose_file": "docker/docker-compose.yml"})
        values = dict(name="immich", slug="immich", branch="main", host=host, repository=upstream,
                      build_source="compose", compose_file="docker/docker-compose.yml",
                      env={"DB_PASSWORD": "s3cret", "UPLOAD_LOCATION": "/mnt/user/photos"},
                      routes=[{"hostname": "photos.example.com", "service": "immich-server", "container": 2283,
                               "tls_mode": "auto"}])
        if deployed:
            values.update(status="running", current_commit_sha=OLD_SHA, last_deployed_at=utcnow() - timedelta(days=1))
        values.update(fields)
        inst = Instance(**values)
        db.add_all([inst, fork])
        await db.flush()
        ids = {"instance": inst.id, "upstream": upstream.id, "fork": fork.id}
        if deployed:
            db.add(Deployment(instance_id=inst.id, branch="main", status="succeeded", commit_sha=OLD_SHA, log="",
                              started_at=utcnow() - timedelta(days=1), finished_at=utcnow() - timedelta(days=1)))
        if failed:
            dep = Deployment(instance_id=inst.id, branch="main", status="failed", commit_sha="e" * 40, log="",
                             started_at=utcnow() - timedelta(hours=1), finished_at=utcnow() - timedelta(hours=1),
                             created_at=utcnow() - timedelta(hours=1))
            db.add(dep)
            await db.flush()
            ids["failed"] = dep.id
        if active:
            db.add(Deployment(instance_id=inst.id, branch="main", status="running", log="", started_at=utcnow()))
        await db.commit()
        return ids


async def _instance(inst_id: uuid.UUID) -> Instance:
    async with get_sessionmaker()() as db:
        return await db.get(Instance, inst_id)


async def test_switch_a_deployed_instance_to_its_fork(admin_client):
    ids = await _seed()
    r = await admin_client.patch(f"/api/v1/instances/{ids['instance']}", json={"repository_id": str(ids["fork"])})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["repository_id"] == str(ids["fork"]) and body["repository"] == "me/immich"
    assert body["branch"] == "trunk"  # no branch given: the fork's default
    inst = await _instance(ids["instance"])
    # Everything else stays: the folder, the paths, the variables, the hostnames and what runs now.
    assert inst.slug == "immich" and inst.compose_file == "docker/docker-compose.yml"
    assert inst.env == {"DB_PASSWORD": "s3cret", "UPLOAD_LOCATION": "/mnt/user/photos"}
    assert inst.routes[0]["hostname"] == "photos.example.com"
    assert inst.current_commit_sha == OLD_SHA and inst.status == "running"
    assert inst.repository_changed_at is not None and inst.runs_previous_repository
    async with get_sessionmaker()() as db:
        event = (await db.scalars(select(AuditEvent).where(AuditEvent.action == "instance.update"))).one()
    assert "repository (immich-app/immich → me/immich)" in event.summary
    assert event.details["repository"] == {"from": "immich-app/immich", "to": "me/immich"}


async def test_a_branch_can_be_named_with_the_switch(admin_client):
    ids = await _seed()
    r = await admin_client.patch(f"/api/v1/instances/{ids['instance']}",
                                 json={"repository_id": str(ids["fork"]), "branch": "my-changes"})
    assert r.status_code == 200, r.text
    assert r.json()["branch"] == "my-changes"


async def test_the_same_repository_is_no_switch(admin_client):
    """The edit form always sends the repository: saving it unchanged is an ordinary edit, even once deployed."""
    ids = await _seed()
    r = await admin_client.patch(f"/api/v1/instances/{ids['instance']}",
                                 json={"repository_id": str(ids["upstream"]), "name": "photos"})
    assert r.status_code == 200, r.text
    inst = await _instance(ids["instance"])
    assert inst.name == "photos" and inst.repository_changed_at is None


async def test_switch_refusals(admin_client):
    ids = await _seed()
    url = f"/api/v1/instances/{ids['instance']}"
    r = await admin_client.patch(url, json={"repository_id": str(uuid.uuid4())})
    assert r.status_code == 400 and r.json()["detail"] == "Unknown repository"
    async with get_sessionmaker()() as db:
        fork = await db.get(Repository, ids["fork"])
        fork.detected_config = {"default_branch_too_long": True}
        await db.commit()
    r = await admin_client.patch(url, json={"repository_id": str(ids["fork"])})
    assert r.status_code == 400 and "specify a branch" in r.json()["detail"]
    # Build settings stay fixed once deployed, with or without a switch.
    r = await admin_client.patch(url, json={"repository_id": str(ids["fork"]), "branch": "main",
                                            "compose_file": "compose.yml"})
    assert r.status_code == 400 and "can't change once" in r.json()["detail"]
    assert (await _instance(ids["instance"])).repository_id == ids["upstream"]


async def test_no_switch_while_a_deployment_runs(admin_client):
    ids = await _seed(active=True)
    r = await admin_client.patch(f"/api/v1/instances/{ids['instance']}", json={"repository_id": str(ids["fork"])})
    assert r.status_code == 409 and "in progress" in r.json()["detail"]


async def test_an_image_instance_has_no_repository_to_switch(admin_client):
    async with get_sessionmaker()() as db:
        fork = Repository(github_id=FORK_ID, full_name="me/immich", owner="me", name="immich",
                          html_url="https://github.com/me/immich", detected_config={})
        host = Host(name="tower", hostname="10.0.0.1", username="deploy", host_key="ssh-ed25519 AAAA", metrics={})
        inst = Instance(name="web", slug="web", branch="latest", host=host, build_source="image", image="nginx:latest")
        db.add_all([fork, inst])
        await db.commit()
        inst_id, fork_id = inst.id, fork.id
    r = await admin_client.patch(f"/api/v1/instances/{inst_id}", json={"repository_id": str(fork_id)})
    assert r.status_code == 400 and "container image" in r.json()["detail"]


async def test_earlier_deploys_are_not_retried_and_migrate_waits(admin_client):
    ids = await _seed(failed=True)
    r = await admin_client.patch(f"/api/v1/instances/{ids['instance']}", json={"repository_id": str(ids["fork"]),
                                                                              "branch": "main"})
    assert r.status_code == 200, r.text
    r = await admin_client.post(f"/api/v1/deployments/{ids['failed']}/retry", json={})
    assert r.status_code == 409
    assert r.json()["detail"] == "immich deploys me/immich since this deployment; deploy it instead"
    inst = await _instance(ids["instance"])
    assert "deploy it, then migrate" in migrate.refusal(inst)


async def test_the_next_deploy_builds_the_fork(admin_client):
    ids = await _seed(build_source="dockerfile", compose_file="docker-compose.yml")
    r = await admin_client.patch(f"/api/v1/instances/{ids['instance']}", json={"repository_id": str(ids["fork"])})
    assert r.status_code == 200, r.text

    class ForkGitHub(FakeGitHub):
        async def get_repository(self, repo_id):
            FakeGitHub.calls.append(f"repo {repo_id}")
            return {"id": repo_id, "full_name": "me/immich", "owner": {"login": "me"}, "name": "immich",
                    "html_url": "https://github.com/me/immich"}

    async with get_sessionmaker()() as db:
        dep = Deployment(instance_id=ids["instance"], branch="trunk", log="")
        db.add(dep)
        await db.commit()
        dep_id = dep.id
    FakeGitHub.calls = []
    await deployer.run_deployment(dep_id, connect=_connect(FakeRemote()), github=ForkGitHub)
    async with get_sessionmaker()() as db:
        dep = await db.get(Deployment, dep_id)
        assert dep.status == "succeeded", dep.log
    assert f"commit {FORK_ID}@trunk" in FakeGitHub.calls and f"tarball {FORK_ID}@{SHA}" in FakeGitHub.calls
    assert not any(str(UPSTREAM_ID) in c for c in FakeGitHub.calls)
    inst = await _instance(ids["instance"])
    assert inst.current_commit_sha == SHA and not inst.runs_previous_repository


async def test_edit_page_offers_the_other_repositories(admin_client):
    ids = await _seed()
    page = (await admin_client.get(f"/instances/{ids['instance']}/edit")).text
    assert f'data-repo-switch data-original="{ids["upstream"]}"' in page
    assert ">me/immich</option>" in page and "data-repo-import" in page and "Or use a GitHub URL" in page
    r = await admin_client.patch(f"/api/v1/instances/{ids['instance']}", json={"repository_id": str(ids["fork"])})
    assert r.status_code == 200
    detail = (await admin_client.get(f"/instances/{ids['instance']}")).text
    assert "from the repository it deployed before; the next deploy builds me/immich" in detail
