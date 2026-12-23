import asyncio
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace as NS

import pytest
from kubernetes import client as k
from kubernetes.client.rest import ApiException
from mcp.server.mcpserver.exceptions import ToolError

from mcp_k8s_safe_triage import server

NOW = datetime(2026, 1, 1, tzinfo=UTC)


@pytest.fixture
def api(monkeypatch):
    fake = NS()
    monkeypatch.setattr(server, "_core", lambda: server.ReadOnlyApi(fake))
    return fake


def returns(*items):
    return lambda *args, **kwargs: NS(items=list(items))


def pod(name, phase="Running", ready="True", waiting=None, terminated=None, account="default", env=()):
    status = k.V1ContainerStatus(
        name="app",
        image="i",
        image_id="i",
        ready=False,
        restart_count=2,
        state=k.V1ContainerState(waiting=waiting),
        last_state=k.V1ContainerState(terminated=terminated),
    )
    container = k.V1Container(name="app", env=[k.V1EnvVar(name=e) for e in env])
    return k.V1Pod(
        metadata=k.V1ObjectMeta(name=name),
        spec=k.V1PodSpec(containers=[container], service_account_name=account),
        status=k.V1PodStatus(
            phase=phase,
            container_statuses=[status],
            conditions=[k.V1PodCondition(type="Ready", status=ready)],
        ),
    )


def test_failing_pods(api):
    api.list_namespaced_pod = returns(
        pod("healthy"),
        pod("finished-job", "Succeeded", ready="False"),
        pod("unready", ready="False"),
        pod(
            "crash", waiting=k.V1ContainerStateWaiting(reason="CrashLoopBackOff", message="password=hunter2")
        ),
        pod("oom", terminated=k.V1ContainerStateTerminated(reason="OOMKilled", exit_code=137)),
    )
    found = {f["pod"]: f for f in server.diagnose_failing_pods()}
    assert set(found) == {"unready", "crash", "oom"}
    assert "OOMKilled, exit 137" in found["oom"]["issues"][0]
    assert "hunter2" not in str(found)


def test_logs_are_scrubbed_before_being_cut(api, monkeypatch):
    monkeypatch.setattr(server, "MAX_LOG_CHARS", 12)
    api.read_namespaced_pod_log = lambda *a, **kw: "password=hunter2hunter2"
    assert "hunter" not in server.get_scrubbed_pod_logs("p")


def test_log_arguments(api):
    seen = {}
    api.read_namespaced_pod_log = lambda *a, **kw: seen.update(kw) or ""
    assert server.get_scrubbed_pod_logs("p", container="app", tail_lines=9999) == "(no log output)"
    assert (seen["tail_lines"], seen["container"]) == (200, "app")


def test_warnings_are_newest_first(api):
    def event(minutes, legacy):
        ts = NOW + timedelta(minutes=minutes)
        return k.CoreV1Event(
            metadata=k.V1ObjectMeta(),
            involved_object=k.V1ObjectReference(kind="Pod", name=f"p{minutes}"),
            last_timestamp=ts if legacy else None,
            event_time=None if legacy else ts,
        )

    api.list_namespaced_event = returns(event(3, True), event(9, False), event(1, True))
    assert [e["object"] for e in server.get_namespace_warnings(limit=2)] == ["Pod/p9", "Pod/p3"]


def test_node_alerts(api):
    def node(name, unschedulable=None, **conditions):
        return k.V1Node(
            metadata=k.V1ObjectMeta(name=name),
            spec=k.V1NodeSpec(unschedulable=unschedulable),
            status=k.V1NodeStatus(
                conditions=[k.V1NodeCondition(type=t, status=s, reason="r") for t, s in conditions.items()]
            ),
        )

    api.list_node = returns(
        node("ok", Ready="True", DiskPressure="False"),
        node("bad", True, Ready="Unknown", MemoryPressure="True", DiskPressure="Unknown"),
    )
    ok, bad = server.check_node_capacity_and_pressure()
    assert ok["alerts"] == ["Healthy"]
    assert len(bad["alerts"]) == 4


@pytest.mark.parametrize(
    "annotated,envs,expected",
    [
        (True, [[server.IRSA_ENV]], "IRSA in use"),
        (True, [[server.POD_IDENTITY_ENV]], "leftover"),
        (False, [[server.POD_IDENTITY_ENV]], "Pod Identity in use"),
        (True, [[server.IRSA_ENV, server.POD_IDENTITY_ENV]], "Both injected"),
        (True, [[]], "restart them"),
        (False, [[server.IRSA_ENV]], "will lose the role"),
        (False, [[]], "No AWS identity"),
        (False, [], "No pods"),
    ],
)
def test_identity_audit(api, annotated, envs, expected):
    annotations = {"eks.amazonaws.com/role-arn": "arn:aws:iam::123456789012:role/app"} if annotated else None
    api.list_namespaced_service_account = returns(
        k.V1ServiceAccount(metadata=k.V1ObjectMeta(name="app", annotations=annotations))
    )
    api.list_namespaced_pod = returns(*[pod(f"p{i}", account="app", env=e) for i, e in enumerate(envs)])
    assert expected in server.audit_workload_identity_bindings()[0]["status"]


def test_api_errors_are_tool_errors_and_scrubbed(api):
    def deny(*args, **kwargs):
        exc = ApiException(status=403, reason="Forbidden")
        exc.body = '{"message": "denied, token=hunter2"}'
        raise exc

    api.list_node = deny
    with pytest.raises(ToolError, match=r"403: denied, token=\[REDACTED\]"):
        server.check_node_capacity_and_pressure()


@pytest.mark.parametrize(
    "call", ["delete_namespaced_pod", "patch_node", "create_namespaced_pod", "connect_get_node_proxy"]
)
def test_mutating_calls_are_blocked(call):
    with pytest.raises(PermissionError):
        getattr(server.ReadOnlyApi(k.CoreV1Api()), call)


def test_current_context_is_never_used(monkeypatch):
    monkeypatch.delenv("K8S_CONTEXT", raising=False)
    monkeypatch.delenv("KUBERNETES_SERVICE_HOST", raising=False)
    with pytest.raises(ToolError, match="No cluster selected"):
        server._core()


def test_tools_are_registered_as_read_only():
    tools = asyncio.run(server.mcp.list_tools())
    assert len(tools) == 5
    assert all(t.annotations.read_only_hint for t in tools)
    logs = next(t for t in tools if t.name == "get_scrubbed_pod_logs")
    assert logs.input_schema["required"] == ["pod_name"]
