"""Exercise the instance forms and Shell page with the existing JavaScript DOM harness."""

from __future__ import annotations

import json

import pytest

from tests.test_review_web import SLIPWAY_JS, run_js


@pytest.mark.parametrize(("wanted", "connect"), [("api", False), ("db", True), ("", True)])
def test_shell_never_redirects_a_stale_link_to_the_only_running_container(tmp_path, wanted, connect):
    shell = SLIPWAY_JS.with_name("shell.js").read_text()
    result = run_js(tmp_path, "var wanted = " + json.dumps(wanted) + ";\n" + """
var picker = h("select", { id: "shell-container", disabled: "" });
picker.append = picker.appendChild;
var button = h("button", { id: "shell-connect", disabled: "" }, [h("span")]);
var state = h("span", { id: "shell-state" });
document.body.appendChild(h("section", { id: "shell", "data-instance": "demo", "data-container": wanted },
  [picker, button, state, h("div", { id: "shell-screen" })]));
const routeFetch = fetch;
fetch = (url, opts) => routeFetch(url, {method: "GET", ...opts});
routes["GET /api/v1/instances/demo/containers"] = { status: 200, body: [
  { Names: "api", State: "exited" }, { Names: "db", State: "running" }
]};
function Option(label, value) { return h("option", { value }, [label]); }
function getComputedStyle() { return { getPropertyValue: () => "" }; }
function ResizeObserver() { this.observe = function () {}; }
window.Terminal = class { open() {} loadAddon() {} onData() {} onResize() {} reset() {} };
window.FitAddon = { FitAddon: class { fit() {} } };
function URLSearchParams(params) { this.toString = () => "container=" + params.container; }
var sockets = [];
function WebSocket(url) { sockets.push(url); this.addEventListener = function () {}; }
""" + shell + """
await settle();
const initial = { value: picker.value, disabled: button.disabled, state: state.textContent, opened: sockets.length };
if (!sockets.length) {
  picker.value = "db";
  user("change", picker);
  user("click", button);
}
done({ initial, sockets });
""")
    initial = result["initial"]
    assert initial["opened"] == int(connect)
    assert initial["disabled"] is not connect
    if not connect:
        assert initial["value"] == "" and "unavailable" in initial["state"]
    assert result["sockets"] == ["ws://slipway.test/api/v1/instances/demo/shell?container=db"]


IMAGE_FORM = """
var lookup = h("button", {"data-image-lookup": ""});
var outBox = h("div", {"data-image-info": ""});
var apply;
Object.defineProperty(outBox, "innerHTML", {set: function () {
  this.textContent = "";
  apply = this.appendChild(h("button", {"data-image-apply": ""}));
}});
function row(source, target) {
  const src = h("input", {"data-f": "source", value: source});
  Object.defineProperty(src, "defaultValue", {value: source, writable: true});
  return h("div", {class: "repeater-row"}, [src, h("input", {"data-f": "target", value: target})]);
}
var template = h("template");
template.content = {cloneNode: () => row("", "")};
var rep = h("div", {id: "vol-rep", "data-repeater": "volumes"}, [row("keep-this", "/config"), template]);
rep.insertBefore = rep.appendChild;
var form = h("form", {"data-preview-form": "", "data-form": "POST /api/v1/instances"}, [
  h("div", {"data-source-form": ""}, [
    h("div", {"data-image-form": ""}, [h("input", {name: "image", value: "redis:7"}), lookup, outBox]),
    h("input", {type: "radio", name: "build_source", value: "image", checked: ""}),
    h("input", {name: "name", value: "Redis prod"}), rep
  ])
]);
document.body.appendChild(form);
routes["GET /api/v1/images/inspect"] = {status: 200, body: {
  ref: "redis:7", volumes: ["/data", "/config", "/local/data", "/local-data"]
}};
document.dispatchEvent(new Event("DOMContentLoaded"));
async function fill() { user("click", lookup); await settle(); user("click", apply); }
"""


def test_image_volume_names_are_independent_and_lookup_preserves_entered_rows(tmp_path):
    scenario = IMAGE_FORM + """
await fill();
const first = window.slipway.serialize(form).volumes;
form.querySelector('[name="name"]').value = "Redis trial";
await fill();
done({first, again: window.slipway.serialize(form).volumes});
"""
    a, b = run_js(tmp_path, scenario), run_js(tmp_path, scenario)
    for result in (a, b):
        assert result["first"] == result["again"]
        saved, *auto = result["first"]
        assert saved == {"source": "keep-this", "target": "/config"}
        assert [v["target"] for v in auto] == ["/data", "/local/data", "/local-data"]
        assert len({v["source"] for v in auto}) == 3
        assert all(v["source"].startswith("redis-prod-") for v in auto)
    left, right = ({v["source"] for v in result["first"][1:]} for result in (a, b))
    assert left.isdisjoint(right)


def test_manual_image_volume_names_need_confirmation_but_saved_and_generated_names_do_not(tmp_path):
    result = run_js(tmp_path, IMAGE_FORM + """
await fill();
var prompts = [];
confirm = (message) => { prompts.push(message); return false; };
user("submit", form);
await settle();
rep.querySelectorAll('[data-f="source"]')[1].value = "shared-data";
user("submit", form);
await settle();
done({ prompts, posts: fetchCalls.filter((call) => call.startsWith("POST")) });
""")
    assert len(result["prompts"]) == 1 and "shared-data" in result["prompts"][0]
    assert "keep-this" not in result["prompts"][0]
    assert result["posts"] == ["POST /api/v1/instances"]


async def test_incomplete_mount_on_the_edit_form_is_refused_and_preserves_saved_data(admin_client, tmp_path):
    from tests.test_compose_volumes import _repo_and_host
    from tests.test_final_ui import _form_tree

    repo_id, host_id = await _repo_and_host()
    mount = {"service": "web", "source": "media", "target": "/media"}
    created = await admin_client.post("/api/v1/instances", json={
        "name": "app", "repository_id": repo_id, "host_id": host_id, "branch": "main",
        "build_source": "compose", "deploy": False, "volumes": [mount],
    })
    assert created.status_code == 201, created.text
    instance_id = created.json()["id"]
    page = (await admin_client.get(f"/instances/{instance_id}/edit")).text
    result = run_js(tmp_path, "const tree = " + json.dumps(_form_tree(page)) + ";\n" + """
function build(n) { return typeof n === "string" ? n : h(n.tag, n.attrs, n.children.map(build)); }
const form = build(tree);
document.body.appendChild(form);
document.dispatchEvent(new Event("DOMContentLoaded"));
await settle();
const mount = form.querySelector("#compose-vol-rep");
mount.querySelector('[data-f="service"]').value = "";
const partial = window.slipway.serialize(form).volumes;
mount.querySelectorAll("[data-f]").forEach(input => { input.value = ""; });
done({partial, empty: window.slipway.serialize(form).volumes});
""")
    assert result["partial"] == [{"source": "media", "target": "/media"}]
    assert result["empty"] == []
    response = await admin_client.patch(f"/api/v1/instances/{instance_id}", json={"volumes": result["partial"]})
    assert response.status_code == 422
    assert (await admin_client.get(f"/api/v1/instances/{instance_id}")).json()["volumes"] == [mount]


def test_branch_picker_ignores_superseded_successes_and_errors(tmp_path):
    result = run_js(tmp_path, """
const repo = h("select", {"data-branches": "#branch"}, [
  h("option", { value: "a", "data-default": "prod" }),
  h("option", { value: "b", "data-default": "main" }),
  h("option", { value: "" }),
]);
const picker = h("select", {id: "branch"});
document.body.appendChild(h("form", {}, [repo, picker]));
const requests = [];
fetch = () => new Promise((resolve, reject) => requests.push({resolve, reject}));
let changes = 0;
picker.addEventListener("change", () => { changes++; });
document.dispatchEvent(new Event("DOMContentLoaded"));
function select(repoId) { repo.value = repoId; user("change", repo); }
const success = names => ({ok: true, json: async () => names});
select("b"); select("a"); select("b");
requests[3].resolve(success(["main", "staging"]));
await settle();
picker.value = "staging";
requests[0].resolve(success(["prod"]));
requests[1].reject(new Error("Earlier request failed"));
await settle();
const selected = {branch: picker.value, error: picker.title, changes};
select("");
requests[2].resolve(success(["prod"]));
await settle();
done({selected, cleared: picker.value, changes});
""")
    assert result["selected"] == {"branch": "staging", "error": "", "changes": 1}
    assert result["cleared"] == "" and result["changes"] == 1
