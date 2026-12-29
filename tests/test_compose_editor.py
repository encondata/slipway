"""The compose file shown and edited in Slipway: reading it, the preflight, saving it, and the deploy that runs it
in place of the repository's."""

from __future__ import annotations

import hashlib
import subprocess

import httpx
import pytest
from sqlalchemy import select, text

from slipway.db.session import get_sessionmaker
from slipway.models import AuditEvent, Deployment, Instance
from slipway.services import deployer, github, ports, preflight
from tests.test_compose_volumes import _compose_seed, _remote
from tests.test_deployer import FakeGitHub, _connect, _instance
from tests.test_preflight import _fake_session, _github
from tests.test_review_web import run_js

THEIRS = "services:\n  web:\n    image: nginx:1.27\n    ports: ['8080:80']\n"
MINE = "services:\n  web:\n    image: nginx:1.28\n    ports: ['8081:80']\n    environment: {TOKEN: hunter2-secret}\n"
DIGEST = hashlib.sha256(THEIRS.encode()).hexdigest()


def _handler(files: dict[str, str]):
    plain = _github(files)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.params.get("ref", "main") != "main":
            return httpx.Response(404, json={"message": "No commit found for the ref"})
        if request.url.path == "/repositories/77/commits/main":
            return httpx.Response(200, json={"sha": "a" * 40, "commit": {"message": "x", "author": {}}, "author": None})
        return plain(request)
    return handler


@pytest.fixture
def repo_files(monkeypatch):
    files = {"docker-compose.yml": THEIRS}
    monkeypatch.setattr(github, "transport_factory", lambda: httpx.MockTransport(_handler(files)))
    monkeypatch.setattr(preflight, "open_session", _fake_session(""))
    return files


async def _setup(client) -> tuple[str, str]:
    repo = await client.post("/api/v1/repositories/import", json={"url": "https://github.com/acme/shop"})
    assert repo.status_code == 200, repo.text
    host = await client.post("/api/v1/hosts", json={"name": "h1", "hostname": "10.0.0.9", "username": "deploy"})
    assert host.status_code in (200, 201), host.text
    return repo.json()["id"], host.json()["id"]


def _body(repo_id: str, host_id: str, **extra) -> dict:
    return {"name": "shop", "repository_id": repo_id, "host_id": host_id, "branch": "main", "build_source": "compose",
            "compose_file": "docker-compose.yml", "deploy": False, **extra}


# ------------------------------------------------------------------- reading it


async def test_reads_the_compose_file_of_a_branch(admin_client, repo_files):
    repo_id, _ = await _setup(admin_client)
    url = f"/api/v1/repositories/{repo_id}/compose-file"
    r = await admin_client.get(url, params={"branch": "main"})
    assert r.status_code == 200, r.text
    assert r.json() == {"found": True, "path": "docker-compose.yml", "text": THEIRS, "digest": DIGEST}
    r = await admin_client.get(url, params={"branch": "main", "compose_file": "docker/compose.yml"})
    assert r.json() == {"found": False, "path": "docker/compose.yml", "text": None, "digest": None}
    # A branch GitHub doesn't know is an error, not a missing file.
    assert (await admin_client.get(url, params={"branch": "gone"})).status_code == 502
    assert (await admin_client.get(url, params={"branch": "main", "compose_file": "../x.yml"})).status_code == 400


# -------------------------------------------------------------------- saving it


async def test_saves_edits_encrypted_and_goes_back_to_the_repository(admin_client, repo_files):
    repo_id, host_id = await _setup(admin_client)
    r = await admin_client.post("/api/v1/instances", json=_body(repo_id, host_id, compose_text=MINE, compose_base=DIGEST))
    assert r.status_code == 201, r.text
    assert r.json()["compose_edited"] is True and "hunter2-secret" not in r.text
    url = f"/api/v1/instances/{r.json()['id']}"
    async with get_sessionmaker()() as db:
        inst = await db.scalar(select(Instance))
        assert (inst.compose_text, inst.compose_base) == (MINE, DIGEST)
        assert "hunter2" not in await db.scalar(text("SELECT compose_text FROM instances"))

    form = (await admin_client.get(f"/instances/{r.json()['id']}/edit")).text
    assert "data-compose-file" in form and "nginx:1.28" in form and f'data-saved data-base="{DIGEST}"' in form
    assert "Edited in Slipway" in (await admin_client.get(f"/instances/{r.json()['id']}")).text

    # Saving something else leaves it; the newer repository file can be acknowledged on its own.
    r = await admin_client.patch(url, json={"auto_ports": False})
    assert r.json()["compose_edited"] is True
    r = await admin_client.patch(url, json={"compose_base": "b" * 64})
    async with get_sessionmaker()() as db:
        inst = await db.scalar(select(Instance))
        assert (inst.compose_text, inst.compose_base) == (MINE, "b" * 64)
    r = await admin_client.patch(url, json={"compose_text": "  \n"})
    assert r.status_code == 200 and r.json()["compose_edited"] is False
    async with get_sessionmaker()() as db:
        inst = await db.scalar(select(Instance))
        assert inst.compose_text is None and inst.compose_base is None
        logs = (await db.scalars(select(AuditEvent))).all()
    assert any("compose file contents (the repository's again)" in (a.summary or "") for a in logs)
    assert not any("hunter2" in f"{a.summary}{a.details}" for a in logs)


async def test_only_compose_instances_have_one(admin_client, repo_files):
    repo_id, host_id = await _setup(admin_client)
    r = await admin_client.post("/api/v1/instances", json=_body(repo_id, host_id, build_source="dockerfile", compose_text=MINE))
    assert r.status_code == 422 and "Only compose instances" in r.text
    r = await admin_client.post("/api/v1/instances", json=_body(repo_id, host_id, compose_text="x" * (256 * 1024 + 1)))
    assert r.status_code == 422
    r = await admin_client.post("/api/v1/instances", json=_body(repo_id, host_id))
    assert r.status_code == 201 and r.json()["compose_edited"] is False


async def test_the_forms_offer_the_toggle(admin_client, repo_files):
    _, host_id = await _setup(admin_client)
    page = (await admin_client.get("/instances/new")).text
    assert "Show the compose file" in page and "data-saved data-base" not in page
    assert "Show the compose file" in (await admin_client.get(f"/hosts/{host_id}")).text  # the claim dialog


# ------------------------------------------------------------------ the preflight


async def test_preflight_checks_the_edited_file(admin_client, repo_files):
    repo_id, host_id = await _setup(admin_client)

    async def check(**extra) -> dict:
        r = await admin_client.post("/api/v1/instances/preflight", json=_body(repo_id, host_id, **extra))
        assert r.status_code == 200, r.text
        return r.json()

    def texts(res: dict, level: str) -> str:
        return "\n".join(c["text"] for c in res["checks"] if c["level"] == level and c["area"] == "source")

    assert "Read docker-compose.yml on main" in texts(await check(), "ok")
    res = await check(compose_text=MINE, compose_base=DIGEST)
    assert "Read docker-compose.yml as edited in Slipway" in texts(res, "ok") and not texts(res, "warning")
    assert "has changed since it was edited" in texts(await check(compose_text=MINE, compose_base="c" * 64), "warning")
    broken = await check(compose_text="services:\n  web:\n    image: nginx\n   ports: []\n")
    assert "its YAML does not parse: line 4, column" in texts(broken, "error")
    assert "no services:" in texts(await check(compose_text="name: x\n"), "error")
    # A file of Slipway's own where the repository has none is fine; without one it is an error.
    assert not texts(await check(compose_text=MINE, compose_file="mine.yml"), "error")
    assert "has no mine.yml" in texts(await check(compose_file="mine.yml"), "error")
    assert texts(await check(compose_text=MINE, branch="gone"), "error")


# --------------------------------------------------------------------- the deploy


async def _run(dep_id, remote) -> Deployment:
    await deployer.run_deployment(dep_id, connect=_connect(remote), github=FakeGitHub)
    async with get_sessionmaker()() as db:
        return await db.get(Deployment, dep_id)


async def test_deploy_runs_the_edited_file_in_the_release():
    dep_id = await _compose_seed(compose_text=MINE, compose_base="c" * 64)
    remote = _remote()
    dep = await _run(dep_id, remote)
    assert dep.status == "succeeded", dep.log
    path = f"{dep.release}/compose.yml"
    assert remote.files[path] == MINE
    aside = next(i for i, c in enumerate(remote.commands) if "compose.yml.slipway-repo" in c)
    first = next(i for i, c in enumerate(remote.commands) if "docker compose" in c and " config " in c)
    assert aside < first  # in place before Compose reads it
    assert "-f compose.yml up -d" in next(c for c in remote.commands if " up -d --build" in c)
    assert "Using the compose file edited in Slipway" in dep.log and "hunter2" not in dep.log


async def test_deploy_without_edits_runs_no_extra_command():
    remote = _remote()
    dep = await _run(await _compose_seed(), remote)
    assert dep.status == "succeeded", dep.log
    assert not any("slipway-repo" in c and "compose.yml" in c for c in remote.commands)
    assert "edited in Slipway" not in dep.log


async def test_deploy_refuses_an_edited_file_it_cannot_decrypt():
    dep_id = await _compose_seed()
    async with get_sessionmaker()() as db:
        await db.execute(text("UPDATE instances SET compose_text = 'not-a-token'"))
        await db.commit()
    remote = _remote()
    dep = await _run(dep_id, remote)
    assert dep.status == "failed" and "could not be decrypted" in dep.error
    assert not remote.commands  # nothing ran with the repository's file instead


def _sh(command: str) -> None:
    subprocess.run(["sh", "-c", command], check=True, capture_output=True, timeout=30)


@pytest.mark.parametrize("has_file", [True, False])
def test_the_repository_file_is_kept_and_comes_back(tmp_path, has_file):
    inst = _instance(build_source="compose", compose_file="docker/compose.yml")
    path = tmp_path / "docker" / "compose.yml"
    if has_file:
        path.parent.mkdir()
        path.write_text(THEIRS)
    for mine in ("first\n", "second\n"):  # a retry places it again on the same release
        _sh(deployer.set_repo_compose_aside_command(inst, str(tmp_path)))
        path.write_text(mine)
    _sh(deployer.restore_repo_compose_command(inst, str(tmp_path)))
    assert (path.read_text() == THEIRS) if has_file else not path.exists()
    assert not list(tmp_path.rglob("*.slipway-repo"))
    _sh(deployer.restore_repo_compose_command(inst, str(tmp_path)))  # nothing to undo
    assert path.exists() == has_file


def test_yaml_problem_names_the_place():
    assert ports.compose_yaml_problem(MINE) is None
    assert ports.compose_yaml_problem("a: b: c\n").startswith("line 1, column 5: ")
    assert ports.load_compose_yaml("services: 2001-99-99\n") is None




# ------------------------------------------------------------------ slipway.js

EDITOR = r"""
var FILES = { "repo-1 main compose.yml": "services:\r\n  web: {}\r\n", "repo-1 dev compose.yml": "services:\n  dev: {}\n",
              "repo-2 main compose.yml": "services:\n  other: {}\n" };
var realFetch = fetch;
fetch = function (url, opts) {
  var m = /repositories\/([^\/]+)\/compose-file\?branch=([^&]+)&compose_file=(.*)$/.exec(url);
  if (m) {
    var text = FILES[[m[1], m[2], m[3]].join(" ")];
    routes["GET " + url.split("?")[0]] = { status: 200, body: { found: text !== undefined, text: text === undefined ? null : text,
      digest: text === undefined ? null : "digest of " + text.length, path: m[3] } };
  }
  return realFetch(url, opts);
};
var area = h("textarea", { "data-compose-text": "", value: SAVED === null ? "" : SAVED });
var hidden = { "data-compose-file": "", "data-repo-select": "#repo", "data-branch-select": "#branch" };
if (EDITING) hidden["data-editing"] = "";
if (SAVED !== null) { hidden["data-saved"] = ""; hidden["data-base"] = "digest of 99"; }
var box = h("div", hidden, [
  h("input", { type: "checkbox", "data-compose-toggle": "" }), h("span", { "data-compose-edited": "", hidden: "" }),
  h("input", { type: "hidden", name: "compose_text", "data-keep-empty": "", disabled: "" }),
  h("input", { type: "hidden", name: "compose_base", disabled: "" }),
  h("div", { "data-compose-panel": "", hidden: "" }, [
    h("p", { "data-compose-status": "" }),
    h("div", { "data-compose-changed": "", hidden: "" }, [h("pre", { "data-compose-theirs": "" }), h("button", { type: "button", "data-compose-keep": "" })]),
    area, h("button", { type: "button", "data-compose-reset": "", disabled: "" }),
  ]),
]);
var form = h("form", { "data-form": (EDITING ? "PATCH /api/v1/instances/i1" : "POST /api/v1/instances") }, [
  h("select", { id: "repo", name: "repository_id" }, [h("option", { value: "repo-1" }, ["one"]), h("option", { value: "repo-2" }, ["two"])]),
  h("select", { id: "branch", name: "branch" }, [h("option", {}, ["main"]), h("option", {}, ["dev"])]),
  h("input", { type: "radio", name: "build_source", value: "compose", checked: "" }),
  h("input", { name: "compose_file", value: "compose.yml" }), box, h("button", { type: "submit" }),
]);
document.body.appendChild(form);
document.dispatchEvent(new Event("DOMContentLoaded"));
var toggle = box.querySelector("[data-compose-toggle]"), panel = box.querySelector("[data-compose-panel]");
async function show(on) { toggle.checked = on; user("change", toggle); await settle(); }
async function pick(sel, value) { form.querySelector(sel).value = value; user("change", form.querySelector(sel)); await settle(); }
async function type(text) { area.value = text; user("input", area); await settle(); }
async function sent() {
  user("submit", form, { submitter: form.querySelector("button[type=submit]") });
  await settle();
  var body = fetchBodies[fetchBodies.length - 1];
  return "compose_text" in body ? [body.compose_text, body.compose_base === undefined ? null : body.compose_base] : "not sent";
}
function reads() { return fetchCalls.filter(function (c) { return c.indexOf("compose-file") > 0; }).length; }
var r = {};
await settle();
"""


def _editor(tmp_path, steps: str, *, saved: str = "null", editing: bool = False) -> dict:
    return run_js(tmp_path, f"var SAVED = {saved}, EDITING = {str(editing).lower()};\n{EDITOR}\n{steps}\ndone(r);")


def test_js_new_instance_shows_edits_and_sends_the_file(tmp_path):
    r = _editor(tmp_path, r"""
r.before = [panel.hidden, reads(), await sent()];
await show(true);
r.shown = [panel.hidden, reads(), area.value, area.readOnly];
r.untouched = await sent();
await type("services:\n  mine: {}\n");
r.edited = await sent();
await show(false);
r.collapsed = [panel.hidden, await sent()];
await show(true);
await pick("#repo", "repo-2");
r.other = [area.value, await sent()];
await pick("#repo", "repo-1");
r.back = [area.value, await sent()];
await pick("#branch", "dev");
r.branch = [area.value, box.querySelector("[data-compose-changed]").hidden, box.querySelector("[data-compose-theirs]").textContent];
await type("services:\n  dev: {}\n");
r.same = await sent();
""")
    mine = ["services:\n  mine: {}\n", "digest of 22"]
    assert r["before"] == [True, 0, "not sent"]  # nothing is read until it is shown
    assert r["shown"] == [False, 1, "services:\n  web: {}\n", False] and r["untouched"] == "not sent"
    assert r["edited"] == mine and r["collapsed"] == [True, mine]  # hiding it keeps the edit
    assert r["other"] == ["services:\n  other: {}\n", "not sent"]  # another repository's file is its own
    assert r["back"] == [mine[0], mine]
    assert r["branch"] == [mine[0], False, "services:\n  dev: {}\n"]  # the other branch's file differs
    assert r["same"] == "not sent"  # typed back to what the repository has


def test_js_saved_edits_are_kept_acknowledged_or_dropped(tmp_path):
    saved = r'"services:\n  saved: {}\n"'
    r = _editor(tmp_path, r"""
await show(true);
r.open = [area.value, await sent(), box.querySelector("[data-compose-changed]").hidden];
user("click", box.querySelector("[data-compose-keep]"));
r.kept = [await sent(), box.querySelector("[data-compose-changed]").hidden];
user("click", box.querySelector("[data-compose-reset]"));
await settle();
r.reset = [area.value, await sent()];
""", saved=saved, editing=True)
    text_ = "services:\n  saved: {}\n"
    assert r["open"] == [text_, "not sent", False]
    assert r["kept"] == [[text_, "digest of 22"], True]
    assert r["reset"] == ["services:\n  web: {}\n", ["", None]]
