import json
import os
import tempfile
import threading
from contextlib import contextmanager
from functools import wraps
from hmac import compare_digest
from urllib.parse import urlparse

import requests
import urllib3
from flask import Flask, Response, jsonify, request, send_from_directory

try:
    import fcntl
except ImportError:
    fcntl = None

# Silence SSL warnings for the internal Grafana endpoints that use verify=False.
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

app = Flask(__name__)


def load_env_file(path):
    if not os.path.exists(path):
        return

    with open(path, "r", encoding="utf-8") as handle:
        for raw_line in handle:
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


load_env_file(os.path.join(BASE_DIR, ".env"))


def bearer_token(value):
    if not value:
        return ""
    return value if value.lower().startswith("bearer ") else f"Bearer {value}"


NOC_BASIC_USER = os.getenv("NOC_BASIC_USER", "")
NOC_BASIC_PASSWORD = os.getenv("NOC_BASIC_PASSWORD", "")

W2_URL = os.getenv("GRAFANA_WEST2_URL", "https://in-west2.controlcloud.app:8888/grafana")
W2_KEY = bearer_token(os.getenv("GRAFANA_WEST2_TOKEN") or os.getenv("W2_KEY", ""))

W3_URL = os.getenv("GRAFANA_WEST3_URL", "https://in-west3.controlcloud.app:8888/grafana")
W3_KEY = bearer_token(os.getenv("GRAFANA_WEST3_TOKEN") or os.getenv("W3_KEY", ""))

ZABBIX_URL = os.getenv("ZABBIX_URL", "https://monitoring.leapswitch.com/api_jsonrpc.php")
ZABBIX_TOKEN = os.getenv("ZABBIX_TOKEN", "")

ACK_CACHE_FILE = os.getenv("ACK_CACHE_FILE", os.path.join(BASE_DIR, "global_acks.json"))
ACK_CACHE_LOCK_FILE = f"{ACK_CACHE_FILE}.lock"
ACK_CACHE_THREAD_LOCK = threading.RLock()
ALLOWED_ZABBIX_PROXY_METHODS = {"trigger.get", "host.get", "item.get"}


def auth_configured():
    return bool(NOC_BASIC_USER and NOC_BASIC_PASSWORD)


def require_auth(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not auth_configured():
            return jsonify({
                "error": "Server authentication is not configured. Set NOC_BASIC_USER and NOC_BASIC_PASSWORD."
            }), 503

        auth = request.authorization
        valid = (
            auth
            and compare_digest(auth.username or "", NOC_BASIC_USER)
            and compare_digest(auth.password or "", NOC_BASIC_PASSWORD)
        )
        if valid:
            return view(*args, **kwargs)

        return Response(
            "Authentication required\n",
            401,
            {"WWW-Authenticate": 'Basic realm="NOC Dashboard"'},
        )

    return wrapped


def require_same_origin():
    origin = request.headers.get("Origin")
    if not origin:
        return True
    return urlparse(origin).netloc == request.host


def missing_config(*names):
    return [name for name in names if not globals().get(name)]


def zabbix_headers():
    return {
        "Content-Type": "application/json-rpc",
        "Authorization": f"Bearer {ZABBIX_TOKEN}",
    }


def zbx_call(method, params, timeout=10):
    if not ZABBIX_TOKEN:
        return None, {"error": "ZABBIX_TOKEN is not configured"}, 503

    payload = {"jsonrpc": "2.0", "method": method, "params": params or {}, "id": 1}
    try:
        response = requests.post(ZABBIX_URL, json=payload, headers=zabbix_headers(), timeout=timeout)
        response.raise_for_status()
        body = response.json()
    except requests.RequestException as exc:
        return None, {"error": f"Zabbix request failed: {exc}"}, 502
    except ValueError:
        return None, {"error": "Zabbix returned invalid JSON"}, 502

    if "error" in body:
        return None, {"error": body["error"]}, 502
    return body.get("result", []), None, 200


def load_acks():
    if not os.path.exists(ACK_CACHE_FILE):
        return {}

    try:
        with open(ACK_CACHE_FILE, "r", encoding="utf-8") as handle:
            data = json.load(handle)
            return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


global_acks = load_acks()


@contextmanager
def ack_cache_lock():
    directory = os.path.dirname(ACK_CACHE_LOCK_FILE)
    if directory:
        os.makedirs(directory, exist_ok=True)

    with ACK_CACHE_THREAD_LOCK:
        with open(ACK_CACHE_LOCK_FILE, "a", encoding="utf-8") as lock_handle:
            if fcntl:
                fcntl.flock(lock_handle.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                if fcntl:
                    fcntl.flock(lock_handle.fileno(), fcntl.LOCK_UN)


def write_acks(acks):
    directory = os.path.dirname(ACK_CACHE_FILE) or "."
    os.makedirs(directory, exist_ok=True)

    fd, tmp_path = tempfile.mkstemp(prefix=".global_acks.", suffix=".tmp", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(acks, handle)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, ACK_CACHE_FILE)
    finally:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)


def save_acks():
    with ack_cache_lock():
        write_acks(global_acks)


@app.route("/healthz", methods=["GET"])
def healthz():
    return jsonify({
        "status": "ok",
        "auth_configured": auth_configured(),
        "zabbix_configured": bool(ZABBIX_TOKEN),
        "grafana_configured": bool(W2_KEY and W3_KEY),
    })


@app.route("/vhi_stats", methods=["GET"])
@require_auth
def get_vhi_stats():
    missing = missing_config("W2_KEY", "W3_KEY")
    if missing:
        return jsonify({"error": f"Missing required config: {', '.join(missing)}"}), 503

    region_configs = {
        "west2": {"url": W2_URL, "key": W2_KEY, "ds_id": "1"},
        "west3": {"url": W3_URL, "key": W3_KEY, "ds_id": "1"},
    }

    queries = {
        "vcpu_total": 'sum(openstack_placement_resource_total{resourcetype="VCPU"}) * avg(openstack_placement_resource_allocation_ratio{resourcetype="VCPU"})',
        "vcpu_used": 'sum(openstack_placement_resource_usage{resourcetype="VCPU"})',
        "ram_total": 'sum(openstack_placement_resource_total{resourcetype="MEMORY_MB"}) * 1024 * 1024',
        "ram_used": 'sum(openstack_placement_resource_usage{resourcetype="MEMORY_MB"}) * 1024 * 1024',
        "storage_total": "job:mdsd_cluster_raw_space_total:sum",
        "storage_used": "job:mdsd_cluster_raw_space_total:sum - job:mdsd_cluster_raw_space_free:sum",
        "license_logical_total": '(sum(mdsd_cluster_licensed_space_bytes * on (node) group_left() (cluster_license_info{is_spla="False"}))) or (sum(mdsd_cluster_licensed_space_bytes))',
        "license_logical_used": 'sum(cluster_fs_allocated_size_bytes{service=~"s3|nfs|iscsi|abgw|compute"})',
    }

    final_output = {}
    for region_name, cfg in region_configs.items():
        headers = {"Authorization": cfg["key"], "Content-Type": "application/json"}
        proxy_url = f"{cfg['url']}/api/datasources/proxy/{cfg['ds_id']}/api/v1/query"
        region_results = {}

        region_errors = {}

        for key, expr in queries.items():
            try:
                response = requests.get(
                    proxy_url,
                    params={"query": expr},
                    headers=headers,
                    timeout=7,
                    verify=False,
                )
                response.raise_for_status()
                body = response.json()
                result = body.get("data", {}).get("result", [])
                if not result:
                    raise ValueError("empty Grafana result")
                region_results[key] = float(result[0]["value"][1])
            except (requests.RequestException, ValueError, KeyError, IndexError, TypeError) as exc:
                region_results[key] = None
                region_errors[key] = str(exc) or exc.__class__.__name__

        if region_errors:
            region_results["_errors"] = region_errors
        final_output[region_name] = region_results

    status = 502 if any(region.get("_errors") for region in final_output.values()) else 200
    return jsonify(final_output), status


@app.route("/zabbix", methods=["POST"])
@require_auth
def zabbix_proxy():
    body = request.get_json(silent=True) or {}
    method = body.get("method")
    params = body.get("params", {})

    if method not in ALLOWED_ZABBIX_PROXY_METHODS:
        return jsonify({"error": "Zabbix method is not allowed"}), 400
    if not isinstance(params, dict):
        return jsonify({"error": "params must be an object"}), 400

    result, error, status = zbx_call(method, params)
    if error:
        return jsonify(error), status
    return jsonify({"result": result})


@app.route("/get_acks", methods=["GET"])
@require_auth
def get_acks():
    global global_acks
    with ack_cache_lock():
        global_acks = load_acks()
    return jsonify(global_acks)


@app.route("/users", methods=["GET"])
@require_auth
def get_users():
    result, error, status = zbx_call(
        "user.get",
        {"output": ["username", "name", "surname"]},
    )
    if error:
        return jsonify(error), status

    users = {
        f"{user.get('name', '')} {user.get('surname', '')}".strip() or user.get("username", "")
        for user in result
    }
    return jsonify(sorted(user for user in users if user))


@app.route("/ack", methods=["POST"])
@require_auth
def acknowledge_alert():
    if not require_same_origin():
        return jsonify({"error": "Cross-origin ACK requests are not allowed"}), 403

    data = request.get_json(silent=True) or {}
    event_id = str(data.get("eventid", "")).strip()
    trigger_id = str(data.get("triggerid", "")).strip()
    user = str(data.get("user", "")).strip()

    if not event_id or not trigger_id or not user:
        return jsonify({"error": "eventid, triggerid, and user are required"}), 400

    user_first_name = user.split()[0]
    params = {
        "eventids": [event_id],
        "action": 6,
        "message": f"Ack via NOC by: {user_first_name}",
    }

    result, error, status = zbx_call("event.acknowledge", params)
    if error:
        active_problems, problem_error, _ = zbx_call(
            "problem.get",
            {"output": ["eventid"], "objectids": [trigger_id], "recent": True, "limit": 1},
        )
        if problem_error or not active_problems:
            return jsonify(error), status

        params["eventids"] = [active_problems[0]["eventid"]]
        result, error, status = zbx_call("event.acknowledge", params)
        if error:
            return jsonify(error), status

    with ack_cache_lock():
        latest_acks = load_acks()
        latest_acks[trigger_id] = user_first_name
        write_acks(latest_acks)
        global_acks.clear()
        global_acks.update(latest_acks)
    return jsonify({"result": bool(result)})


@app.route("/", methods=["GET"])
@require_auth
def index():
    return send_from_directory(BASE_DIR, "zabbix.html")


@app.route("/<path:filename>", methods=["GET"])
@require_auth
def pages(filename):
    if filename not in {"zabbix.html", "memory.html"}:
        return jsonify({"error": "Not found"}), 404
    return send_from_directory(BASE_DIR, filename)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "5000")))
