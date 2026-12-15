#!/usr/bin/env python3
"""XOA VM Emergency Reboot & Start Portal backend service.

Provides an LDAP-authenticated, audited web proxy over Xen Orchestra REST API v0
so business operations teams can locate OOM-frozen or halted VMs and trigger
hard_reboot / clean_reboot / start without exposing the XOA API token.
"""

from __future__ import annotations

import ipaddress
import json
import os
import platform
import re
import secrets
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import requests
import urllib3
from flask import Flask, jsonify, render_template, request, session
from ldap3 import ALL, Connection, Server
from ldap3.core.exceptions import LDAPBindError, LDAPException
from ldap3.utils.conv import escape_filter_chars

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

BASE_DIR = Path(__file__).resolve().parent
CONFIG_PATH = Path(os.environ.get("XOA_PORTAL_CONFIG", BASE_DIR / "config.json"))
SECRET_FILE = BASE_DIR / ".session_secret"

ACTION_LABELS = {
    "hard_reboot": "强制重启 (Hard Reboot)",
    "clean_reboot": "优雅重启 (Clean Reboot)",
    "start": "开机 (Start)",
}

VM_FIELDS = "id,uuid,name_label,name_description,power_state,addresses,mainIpAddress,CPUs,memory,tags,is_a_template,is_control_domain,$container,affinityHost"
HOST_FIELDS = "id,uuid,name_label,address"


def load_config() -> Dict[str, Any]:
    """Load configuration from config.json and apply environment overrides."""
    cfg: Dict[str, Any] = {
        "xoa_url": "http://10.30.202.201",
        "xoa_token": "",
        "xoa_username": "",
        "xoa_password": "",
        "token_renew_before_days": 7,
        "token_check_interval_hours": 6,
        "verify_ssl": False,
        "host": "0.0.0.0",
        "port": 8090,
        "allowed_actions": ["hard_reboot", "clean_reboot", "start"],
        "cooldown_seconds": 15,
        "vm_allow_regex": "",
        "vm_deny_regex": "",
        "audit_log_file": "audit_log.jsonl",
        "session_secret": "",
        "session_ttl_hours": 12,
        "ldap": {
            "enabled": True,
            "server_url": "ldap://ldap.nykjsrv.cn:389",
            "bind_dn": "uid=jumpserveronline,cn=users,cn=accounts,dc=nykjsrv,dc=cn",
            "bind_password": "",
            "search_base": "cn=users,cn=accounts,dc=nykjsrv,dc=cn",
            "user_filter": "(|(cn=%(user)s)(uid=%(user)s))",
            "attr_map": {"username": "uid", "name": "cn", "email": "mail"},
            "use_ssl": False,
            "connect_timeout": 8,
        },
        "feishu": {
            "enabled": False,
            "app_id": "",
            "app_secret": "",
            "receive_id": "",
            "receive_id_type": "chat_id",
        },
    }
    if CONFIG_PATH.exists():
        with CONFIG_PATH.open("r", encoding="utf-8") as f:
            loaded = json.load(f)
            if isinstance(loaded, dict):
                ldap_loaded = loaded.pop("ldap", None)
                feishu_loaded = loaded.pop("feishu", None)
                cfg.update(loaded)
                if isinstance(ldap_loaded, dict):
                    cfg["ldap"].update(ldap_loaded)
                if isinstance(feishu_loaded, dict):
                    cfg["feishu"].update(feishu_loaded)

    if os.environ.get("XOA_URL"):
        cfg["xoa_url"] = os.environ["XOA_URL"]
    if os.environ.get("XOA_TOKEN"):
        cfg["xoa_token"] = os.environ["XOA_TOKEN"]
    if os.environ.get("XOA_USERNAME"):
        cfg["xoa_username"] = os.environ["XOA_USERNAME"]
    if os.environ.get("XOA_PASSWORD"):
        cfg["xoa_password"] = os.environ["XOA_PASSWORD"]
    if os.environ.get("XOA_PORTAL_PORT"):
        cfg["port"] = int(os.environ["XOA_PORTAL_PORT"])
    if os.environ.get("XOA_PORTAL_HOST"):
        cfg["host"] = os.environ["XOA_PORTAL_HOST"]
    if os.environ.get("PORTAL_SESSION_SECRET"):
        cfg["session_secret"] = os.environ["PORTAL_SESSION_SECRET"]
    if os.environ.get("LDAP_SERVER_URL"):
        cfg["ldap"]["server_url"] = os.environ["LDAP_SERVER_URL"]
    if os.environ.get("LDAP_BIND_DN"):
        cfg["ldap"]["bind_dn"] = os.environ["LDAP_BIND_DN"]
    if os.environ.get("LDAP_BIND_PASSWORD"):
        cfg["ldap"]["bind_password"] = os.environ["LDAP_BIND_PASSWORD"]
    if os.environ.get("FEISHU_APP_ID"):
        cfg["feishu"]["app_id"] = os.environ["FEISHU_APP_ID"]
    if os.environ.get("FEISHU_APP_SECRET"):
        cfg["feishu"]["app_secret"] = os.environ["FEISHU_APP_SECRET"]
    if os.environ.get("FEISHU_RECEIVE_ID"):
        cfg["feishu"]["receive_id"] = os.environ["FEISHU_RECEIVE_ID"]

    cfg["xoa_url"] = str(cfg["xoa_url"]).rstrip("/")
    cfg["xoa_token"] = str(cfg["xoa_token"]).strip()
    return cfg


def resolve_session_secret(cfg: Dict[str, Any]) -> str:
    """Resolve Flask session secret key, persisting a random secret on first run."""
    configured = str(cfg.get("session_secret") or "").strip()
    if configured:
        return configured
    if SECRET_FILE.exists():
        saved = SECRET_FILE.read_text(encoding="utf-8").strip()
        if saved:
            return saved
    generated = secrets.token_hex(32)
    SECRET_FILE.parent.mkdir(parents=True, exist_ok=True)
    SECRET_FILE.write_text(generated, encoding="utf-8")
    return generated


CONFIG = load_config()
AUDIT_FILE = Path(CONFIG["audit_log_file"])
if not AUDIT_FILE.is_absolute():
    AUDIT_FILE = BASE_DIR / AUDIT_FILE
SECRET_FILE = AUDIT_FILE.parent / ".session_secret"
TOKEN_STATE_FILE = AUDIT_FILE.parent / "xoa_token_state.json"

_audit_lock = threading.Lock()
_cooldown_lock = threading.Lock()
_feishu_lock = threading.Lock()
_xoa_token_lock = threading.Lock()
_last_action_ts: Dict[str, float] = {}
_feishu_token_cache: Dict[str, Any] = {"token": "", "expires_at": 0.0}
_xoa_token_state: Dict[str, Any] = {
    "token": CONFIG["xoa_token"],
    "expiration": 0,
    "user_id": "",
    "last_renew_mono": 0.0,
}


def _load_persisted_xoa_token() -> None:
    """Restore persisted XOA token if newer/unexpired."""
    if not TOKEN_STATE_FILE.exists():
        return
    try:
        saved = json.loads(TOKEN_STATE_FILE.read_text(encoding="utf-8"))
        if not isinstance(saved, dict):
            return
        tok = str(saved.get("token") or "").strip()
        exp = int(saved.get("expiration") or 0)
        now_ms = int(time.time() * 1000)
        if tok and (exp == 0 or exp > now_ms + 60_000):
            _xoa_token_state["token"] = tok
            _xoa_token_state["expiration"] = exp
            _xoa_token_state["user_id"] = str(saved.get("user_id") or "")
    except Exception as exc:
        print(f"[!] 读取持久化 XOA Token 状态失败: {exc}", flush=True)


def _save_persisted_xoa_token() -> None:
    """Persist current XOA token metadata to writable data volume."""
    TOKEN_STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "token": _xoa_token_state["token"],
        "expiration": _xoa_token_state["expiration"],
        "user_id": _xoa_token_state["user_id"],
        "updated_at": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
    }
    TOKEN_STATE_FILE.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    try:
        os.chmod(TOKEN_STATE_FILE, 0o600)
    except OSError:
        pass


_load_persisted_xoa_token()

app = Flask(
    __name__,
    template_folder=str(BASE_DIR / "templates"),
    static_folder=str(BASE_DIR / "static"),
)
app.secret_key = resolve_session_secret(CONFIG)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=int(CONFIG.get("session_ttl_hours", 12))),
)


def ldap_enabled() -> bool:
    return bool(CONFIG.get("ldap", {}).get("enabled", True))


def current_user() -> Optional[Dict[str, str]]:
    """Return authenticated user dict from session or None."""
    user = session.get("user")
    return user if isinstance(user, dict) and user.get("username") else None


def login_required(fn):
    """Protect API endpoints behind LDAP session authentication."""

    @wraps(fn)
    def wrapper(*args, **kwargs):
        if ldap_enabled() and not current_user():
            return jsonify({"ok": False, "error": "未登录或登录已过期，请先通过 LDAP 验证身份", "auth_required": True}), 401
        return fn(*args, **kwargs)

    return wrapper


def _attr_str(entry: Any, attr_name: str) -> str:
    """Extract a clean scalar string from an ldap3 entry attribute."""
    if not attr_name or not hasattr(entry, attr_name):
        return ""
    raw = getattr(entry, attr_name).value
    if isinstance(raw, list):
        return str(raw[0]).strip() if raw else ""
    return str(raw).strip() if raw is not None else ""


def authenticate_ldap(username_input: str, password: str) -> Tuple[Optional[Dict[str, str]], Optional[str]]:
    """Authenticate a user against LDAP using service bind + search + user bind."""
    username_clean = username_input.strip()
    if not username_clean or not password:
        return None, "请输入用户名和密码"

    ldap_cfg = CONFIG.get("ldap", {})
    server_url = str(ldap_cfg.get("server_url") or "").strip()
    parsed = urlparse(server_url)
    host = parsed.hostname or server_url
    use_ssl = bool(ldap_cfg.get("use_ssl", False)) or parsed.scheme.lower() == "ldaps"
    port = parsed.port or (636 if use_ssl else 389)
    timeout = int(ldap_cfg.get("connect_timeout", 8))

    bind_dn = str(ldap_cfg.get("bind_dn") or "").strip()
    bind_password = str(ldap_cfg.get("bind_password") or "")
    search_base = str(ldap_cfg.get("search_base") or "").strip()
    filter_tpl = str(ldap_cfg.get("user_filter") or "(cn=%(user)s)")
    attr_map = ldap_cfg.get("attr_map") or {"username": "uid", "name": "cn", "email": "mail"}

    escaped_user = escape_filter_chars(username_clean)
    try:
        search_filter = filter_tpl % {"user": escaped_user}
    except (KeyError, ValueError, TypeError):
        search_filter = f"(cn={escaped_user})"

    search_attrs = list({str(v) for v in attr_map.values() if v})

    try:
        server = Server(host, port=port, use_ssl=use_ssl, get_info=ALL, connect_timeout=timeout)

        # 1. Service bind (or anonymous bind if bind_password is omitted) to locate user DN
        if bind_dn and bind_password:
            search_conn = Connection(server, user=bind_dn, password=bind_password, auto_bind=True, receive_timeout=timeout)
        else:
            search_conn = Connection(server, auto_bind=True, receive_timeout=timeout)

        try:
            search_ok = search_conn.search(
                search_base=search_base,
                search_filter=search_filter,
                attributes=search_attrs,
            )
            if not search_ok or not search_conn.entries:
                if not bind_password:
                    return None, "未找到匹配用户（若 LDAP 禁止匿名查询，请在 config.json 填写 ldap.bind_password）"
                return None, "用户名或密码错误"

            if len(search_conn.entries) > 1:
                return None, "匹配到多个 LDAP 用户，请联系管理员检查过滤规则"

            entry = search_conn.entries[0]
            user_dn = entry.entry_dn
            mapped_user = {
                "username": _attr_str(entry, attr_map.get("username", "uid")) or username_clean,
                "name": _attr_str(entry, attr_map.get("name", "cn")) or username_clean,
                "email": _attr_str(entry, attr_map.get("email", "mail")),
                "dn": user_dn,
            }
        finally:
            search_conn.unbind()

        # 2. Verify user's actual password by binding as user_dn
        user_conn = Connection(server, user=user_dn, password=password, auto_bind=True, receive_timeout=timeout)
        user_conn.unbind()
        return mapped_user, None

    except LDAPBindError as exc:
        msg = str(exc).lower()
        if bind_dn and bind_password and "invalid credentials" in msg:
            # Could be either bad user password or bad service bind_password; check context safely
            return None, "LDAP 认证失败：用户名或密码错误（或服务账号绑定凭据无效）"
        return None, "用户名或密码错误"
    except LDAPException as exc:
        return None, f"LDAP 服务连接或查询异常: {exc}"
    except Exception as exc:
        return None, f"LDAP 认证异常: {exc}"


def get_active_xoa_token() -> str:
    """Return the currently active XOA authentication token."""
    with _xoa_token_lock:
        return str(_xoa_token_state.get("token") or "")


def can_auto_renew_xoa_token() -> bool:
    """Return True if we have credentials or an active token to renew XOA tokens."""
    has_creds = bool(str(CONFIG.get("xoa_username") or "").strip() and str(CONFIG.get("xoa_password") or ""))
    return has_creds or bool(get_active_xoa_token())


def _xoa_basic_auth() -> Optional[Tuple[str, str]]:
    user = str(CONFIG.get("xoa_username") or "").strip()
    pw = str(CONFIG.get("xoa_password") or "")
    return (user, pw) if user and pw else None


def _sync_current_token_metadata() -> None:
    """Fetch expiration metadata for the active XOA token if unknown."""
    token = get_active_xoa_token()
    if not token:
        return
    base = CONFIG["xoa_url"]
    verify = bool(CONFIG.get("verify_ssl", False))
    try:
        resp = requests.get(
            f"{base}/rest/v0/users/me/authentication_tokens",
            headers={"Cookie": f"authenticationToken={token}", "Accept": "application/json"},
            verify=verify,
            timeout=10,
        )
        if resp.status_code == 401 and _xoa_basic_auth():
            resp = requests.get(
                f"{base}/rest/v0/users/me/authentication_tokens",
                auth=_xoa_basic_auth(),
                headers={"Accept": "application/json"},
                verify=verify,
                timeout=10,
            )
        if resp.status_code == 200 and isinstance(resp.json(), list):
            for item in resp.json():
                if isinstance(item, dict) and item.get("id") == token:
                    with _xoa_token_lock:
                        _xoa_token_state["expiration"] = int(item.get("expiration") or 0)
                        _xoa_token_state["user_id"] = str(item.get("user_id") or "")
                        _save_persisted_xoa_token()
                    break
    except Exception as exc:
        print(f"[!] 同步 XOA Token 有效期失败: {exc}", flush=True)


def renew_xoa_token(force: bool = False) -> bool:
    """Issue a fresh XOA authentication token via REST v0 and persist it."""
    with _xoa_token_lock:
        if not force and (time.monotonic() - float(_xoa_token_state.get("last_renew_mono") or 0.0)) < 30:
            return True

    base = CONFIG["xoa_url"]
    verify = bool(CONFIG.get("verify_ssl", False))
    basic_auth = _xoa_basic_auth()
    current_token = get_active_xoa_token()

    req_kwargs: Dict[str, Any] = {"verify": verify, "timeout": 12}
    if basic_auth:
        req_kwargs["auth"] = basic_auth
        req_kwargs["headers"] = {"Content-Type": "application/json", "Accept": "application/json"}
    elif current_token:
        req_kwargs["headers"] = {
            "Cookie": f"authenticationToken={current_token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
    else:
        return False

    try:
        user_id = str(_xoa_token_state.get("user_id") or "").strip()
        if not user_id:
            r_me = requests.get(f"{base}/rest/v0/users/me", **req_kwargs)
            if r_me.status_code == 200 and isinstance(r_me.json(), dict):
                user_id = str(r_me.json().get("id") or "").strip()
        target_path = f"/rest/v0/users/{user_id}/authentication_tokens" if user_id else "/rest/v0/users/me/authentication_tokens"

        # Request 30 days validity; if rejected by maxTokenValidity, fallback to server default
        payload: Dict[str, Any] = {"description": "xoa-reboot-portal-auto-renew", "expiresIn": "30 days"}
        r_tok = requests.post(f"{base}{target_path}", json=payload, **req_kwargs)
        if r_tok.status_code == 400:
            r_tok = requests.post(
                f"{base}{target_path}",
                json={"description": "xoa-reboot-portal-auto-renew"},
                **req_kwargs,
            )

        if r_tok.status_code not in (200, 201):
            print(f"[!] XOA Token 自动续期失败: HTTP {r_tok.status_code} {r_tok.text[:200]}", flush=True)
            return False

        data = r_tok.json()
        tok_obj = data.get("token") if isinstance(data, dict) else None
        if not isinstance(tok_obj, dict) or not tok_obj.get("id"):
            print(f"[!] XOA Token 续期返回格式异常: {data}", flush=True)
            return False

        new_tok = str(tok_obj["id"]).strip()
        new_exp = int(tok_obj.get("expiration") or 0)
        new_uid = str(tok_obj.get("user_id") or user_id)
        with _xoa_token_lock:
            _xoa_token_state["token"] = new_tok
            _xoa_token_state["expiration"] = new_exp
            _xoa_token_state["user_id"] = new_uid
            _xoa_token_state["last_renew_mono"] = time.monotonic()
            _save_persisted_xoa_token()

        exp_iso = (
            datetime.fromtimestamp(new_exp / 1000, tz=timezone.utc).astimezone().isoformat(timespec="seconds")
            if new_exp
            else "未知"
        )
        print(f"[*] XOA Token 自动续期成功，新 Token 有效期至 {exp_iso}", flush=True)
        return True
    except Exception as exc:
        print(f"[!] XOA Token 自动续期异常: {exc}", flush=True)
        return False


def ensure_valid_xoa_token(force: bool = False) -> bool:
    """Check active XOA token remaining lifetime and renew proactively if needed."""
    if not can_auto_renew_xoa_token():
        return bool(get_active_xoa_token())

    if not force:
        with _xoa_token_lock:
            exp = int(_xoa_token_state.get("expiration") or 0)
            tok = str(_xoa_token_state.get("token") or "")
        if tok and exp == 0:
            _sync_current_token_metadata()
            with _xoa_token_lock:
                exp = int(_xoa_token_state.get("expiration") or 0)

        renew_before_ms = int(CONFIG.get("token_renew_before_days", 7)) * 86400 * 1000
        now_ms = int(time.time() * 1000)
        if tok and exp > (now_ms + renew_before_ms):
            return True

    return renew_xoa_token(force=force)


def get_token_status_summary() -> Dict[str, Any]:
    """Return non-sensitive token expiration summary for /api/health."""
    with _xoa_token_lock:
        exp = int(_xoa_token_state.get("expiration") or 0)
    now_ms = int(time.time() * 1000)
    expires_at = (
        datetime.fromtimestamp(exp / 1000, tz=timezone.utc).astimezone().isoformat(timespec="seconds")
        if exp
        else ""
    )
    remaining_days = round((exp - now_ms) / 86400000, 1) if exp else None
    return {
        "auto_renew_enabled": can_auto_renew_xoa_token(),
        "token_expires_at": expires_at,
        "token_remaining_days": remaining_days,
    }


def xoa_headers() -> Dict[str, str]:
    """Build authentication headers for XOA REST v0."""
    return {
        "Cookie": f"authenticationToken={get_active_xoa_token()}",
        "Content-Type": "application/json",
        "Accept": "application/json",
    }


def xoa_request(
    method: str,
    path: str,
    params: Optional[Dict[str, Any]] = None,
    json_body: Optional[Dict[str, Any]] = None,
    timeout: int = 25,
) -> requests.Response:
    """Send an HTTP request to XOA, auto-renewing and retrying once on 401."""
    url = f"{CONFIG['xoa_url']}{path}"
    verify = bool(CONFIG.get("verify_ssl", False))
    resp = requests.request(
        method=method,
        url=url,
        headers=xoa_headers(),
        params=params,
        json=json_body,
        verify=verify,
        timeout=timeout,
    )
    if resp.status_code == 401 and can_auto_renew_xoa_token():
        if renew_xoa_token(force=True):
            resp = requests.request(
                method=method,
                url=url,
                headers=xoa_headers(),
                params=params,
                json=json_body,
                verify=verify,
                timeout=timeout,
            )
    return resp


def extract_ipv4s(vm: Dict[str, Any]) -> List[str]:
    """Extract valid IPv4 addresses from a VM object, keeping mainIpAddress first."""
    ordered: List[str] = []
    seen = set()

    def add_ip(candidate: Any) -> None:
        if not isinstance(candidate, str):
            return
        val = candidate.strip()
        if not val or val in seen:
            return
        try:
            ip_obj = ipaddress.ip_address(val)
            if ip_obj.version == 4:
                seen.add(val)
                ordered.append(val)
        except ValueError:
            pass

    add_ip(vm.get("mainIpAddress"))

    addresses = vm.get("addresses")
    if isinstance(addresses, dict):
        for key in sorted(addresses.keys()):
            if "ipv4" in str(key).lower() or "/" not in str(key):
                add_ip(addresses[key])

    return ordered


def parse_cpu_count(raw_cpus: Any) -> Optional[int]:
    """Parse XOA CPUs field (dict or int) into core count."""
    if isinstance(raw_cpus, int):
        return raw_cpus
    if isinstance(raw_cpus, dict):
        num = raw_cpus.get("number")
        if isinstance(num, int):
            return num
    return None


def parse_memory_gb(raw_mem: Any) -> Optional[float]:
    """Parse XOA memory field (dict or int bytes) into GiB."""
    size_bytes: Optional[int] = None
    if isinstance(raw_mem, (int, float)):
        size_bytes = int(raw_mem)
    elif isinstance(raw_mem, dict):
        if isinstance(raw_mem.get("size"), (int, float)):
            size_bytes = int(raw_mem["size"])
        elif isinstance(raw_mem.get("static"), list) and len(raw_mem["static"]) >= 2:
            val = raw_mem["static"][1]
            if isinstance(val, (int, float)):
                size_bytes = int(val)
    if size_bytes and size_bytes > 0:
        return round(size_bytes / (1024 ** 3), 1)
    return None


def is_vm_allowed(vm: Dict[str, Any]) -> bool:
    """Filter out templates/control domains and apply optional allow/deny regex."""
    if vm.get("is_a_template") or vm.get("is_control_domain"):
        return False

    name = str(vm.get("name_label") or "")
    allow_re = str(CONFIG.get("vm_allow_regex") or "").strip()
    deny_re = str(CONFIG.get("vm_deny_regex") or "").strip()

    if allow_re and not re.search(allow_re, name, re.IGNORECASE):
        return False
    if deny_re and re.search(deny_re, name, re.IGNORECASE):
        return False
    return True


def _match_host_info(vm: Dict[str, Any], host_map: Optional[Dict[str, Dict[str, str]]]) -> Dict[str, str]:
    """Resolve physical host metadata from VM $container or affinityHost."""
    if not host_map:
        return {"id": "", "name": "", "ip": ""}
    for key in ("$container", "affinityHost"):
        ref = str(vm.get(key) or "").strip()
        if ref and ref in host_map:
            return host_map[ref]
    return {"id": "", "name": "", "ip": ""}


def normalize_vm(vm: Dict[str, Any], host_map: Optional[Dict[str, Dict[str, str]]] = None) -> Dict[str, Any]:
    """Convert raw XOA VM payload into the clean schema expected by the UI."""
    vm_id = str(vm.get("id") or vm.get("uuid") or "").strip()
    ips = extract_ipv4s(vm)
    tags = vm.get("tags") if isinstance(vm.get("tags"), list) else []
    host_info = _match_host_info(vm, host_map)
    return {
        "id": vm_id,
        "uuid": str(vm.get("uuid") or vm_id),
        "name_label": str(vm.get("name_label") or "Unnamed"),
        "name_description": str(vm.get("name_description") or ""),
        "power_state": str(vm.get("power_state") or "Unknown"),
        "ips": ips,
        "main_ip": ips[0] if ips else "",
        "host_id": host_info["id"],
        "host_name": host_info["name"],
        "host_ip": host_info["ip"],
        "cpus": parse_cpu_count(vm.get("CPUs")),
        "memory_gb": parse_memory_gb(vm.get("memory")),
        "tags": [str(t) for t in tags],
    }


def fetch_host_detail(path_or_id: str) -> Optional[Dict[str, Any]]:
    """Fetch a single physical host detail object from XOA."""
    path = path_or_id if path_or_id.startswith("/") else f"/rest/v0/hosts/{path_or_id}"
    try:
        resp = xoa_request("GET", path, timeout=10)
        if resp.status_code == 200:
            data = resp.json()
            if isinstance(data, dict):
                return data
    except requests.RequestException:
        pass
    return None


def fetch_host_map() -> Dict[str, Dict[str, str]]:
    """Fetch all physical hosts from XOA and map host id/uuid -> host metadata."""
    candidates = [
        ("/rest/v0/hosts", {"fields": HOST_FIELDS}),
        ("/rest/v0/hosts", {"fields": "*"}),
        ("/rest/v0/hosts", None),
    ]
    resp: Optional[requests.Response] = None
    for path, params in candidates:
        try:
            resp = xoa_request("GET", path, params=params, timeout=20)
        except requests.RequestException:
            return {}
        if resp.status_code == 200:
            break
        if resp.status_code != 400:
            return {}

    if resp is None or resp.status_code != 200:
        return {}

    raw_list = resp.json()
    if not isinstance(raw_list, list) or not raw_list:
        return {}

    host_objects: List[Dict[str, Any]] = []
    if isinstance(raw_list[0], dict):
        host_objects = raw_list
    elif isinstance(raw_list[0], str):
        with ThreadPoolExecutor(max_workers=15) as executor:
            futures = [executor.submit(fetch_host_detail, item) for item in raw_list]
            for fut in as_completed(futures):
                detail = fut.result()
                if detail:
                    host_objects.append(detail)

    host_map: Dict[str, Dict[str, str]] = {}
    for host in host_objects:
        if not isinstance(host, dict):
            continue
        hid = str(host.get("id") or host.get("uuid") or "").strip()
        huuid = str(host.get("uuid") or hid).strip()
        info = {
            "id": hid,
            "name": str(host.get("name_label") or "").strip(),
            "ip": str(host.get("address") or "").strip(),
        }
        if hid:
            host_map[hid] = info
        if huuid:
            host_map[huuid] = info
    return host_map


def resolve_single_vm_host_map(vm: Dict[str, Any]) -> Dict[str, Dict[str, str]]:
    """Resolve host metadata for a single VM without fetching all hosts."""
    for key in ("$container", "affinityHost"):
        ref = str(vm.get(key) or "").strip()
        if not ref:
            continue
        detail = fetch_host_detail(ref)
        if detail and detail.get("address"):
            info = {
                "id": str(detail.get("id") or ref),
                "name": str(detail.get("name_label") or "").strip(),
                "ip": str(detail.get("address") or "").strip(),
            }
            return {ref: info}
    return {}


def fetch_vm_detail(path_or_id: str) -> Optional[Dict[str, Any]]:
    """Fetch a single VM detail object from XOA."""
    path = path_or_id if path_or_id.startswith("/") else f"/rest/v0/vms/{path_or_id}"
    try:
        resp = xoa_request("GET", path, timeout=15)
        if resp.status_code == 200:
            data = resp.json()
            if isinstance(data, dict):
                return data
    except requests.RequestException:
        pass
    return None


def fetch_all_vms() -> Tuple[List[Dict[str, Any]], Optional[str]]:
    """Fetch all VMs and physical host mappings from XOA with progressive fallback."""
    candidates = [
        ("/rest/v0/vms", {"fields": VM_FIELDS}),
        ("/rest/v0/vms", {"fields": "*"}),
        ("/rest/v0/vms", None),
    ]

    with ThreadPoolExecutor(max_workers=2) as pool:
        host_future = pool.submit(fetch_host_map)

        resp: Optional[requests.Response] = None
        for path, params in candidates:
            try:
                resp = xoa_request("GET", path, params=params, timeout=30)
            except requests.RequestException as exc:
                return [], f"无法连接 XOA ({CONFIG['xoa_url']}): {exc}"

            if resp.status_code == 200:
                break
            if resp.status_code != 400:
                return [], f"XOA API 返回错误 HTTP {resp.status_code}: {resp.text[:200]}"

        host_map = host_future.result()

    if resp is None or resp.status_code != 200:
        return [], "XOA VM 列表接口请求失败"

    raw_list = resp.json()
    if not isinstance(raw_list, list):
        return [], "XOA 返回格式异常，预期为列表"

    if not raw_list:
        return [], None

    vm_objects: List[Dict[str, Any]] = []
    if isinstance(raw_list[0], dict):
        vm_objects = raw_list
    elif isinstance(raw_list[0], str):
        with ThreadPoolExecutor(max_workers=20) as executor:
            futures = [executor.submit(fetch_vm_detail, item) for item in raw_list]
            for fut in as_completed(futures):
                detail = fut.result()
                if detail:
                    vm_objects.append(detail)

    normalized = [normalize_vm(vm, host_map=host_map) for vm in vm_objects if isinstance(vm, dict) and is_vm_allowed(vm)]
    normalized.sort(key=lambda x: (0 if x["power_state"] == "Running" else 1, x["name_label"].lower()))
    return normalized, None


def append_audit_record(record: Dict[str, Any]) -> None:
    """Append an audit log record to audit_log.jsonl safely."""
    with _audit_lock:
        AUDIT_FILE.parent.mkdir(parents=True, exist_ok=True)
        with AUDIT_FILE.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")


def get_feishu_tenant_token() -> Optional[str]:
    """Fetch and cache Feishu tenant_access_token."""
    fs_cfg = CONFIG.get("feishu", {})
    app_id = str(fs_cfg.get("app_id") or "").strip()
    app_secret = str(fs_cfg.get("app_secret") or "").strip()
    if not app_id or not app_secret:
        return None

    now = time.monotonic()
    with _feishu_lock:
        if _feishu_token_cache["token"] and now < _feishu_token_cache["expires_at"]:
            return _feishu_token_cache["token"]

    resp = requests.post(
        "https://open.feishu.cn/open-apis/auth/v3/tenant_access_token/internal",
        json={"app_id": app_id, "app_secret": app_secret},
        timeout=8,
    )
    data = resp.json()
    if resp.status_code != 200 or data.get("code") != 0:
        raise RuntimeError(f"获取飞书 token 失败: HTTP {resp.status_code} {data}")

    token = str(data.get("tenant_access_token") or "")
    expire_sec = int(data.get("expire") or 7200)
    with _feishu_lock:
        _feishu_token_cache["token"] = token
        _feishu_token_cache["expires_at"] = time.monotonic() + max(60, expire_sec - 120)
    return token


def send_feishu_card(record: Dict[str, Any], is_failure_followup: bool = False) -> Tuple[bool, str]:
    """Send an execution notification card to the configured Feishu chat."""
    fs_cfg = CONFIG.get("feishu", {})
    if not fs_cfg.get("enabled"):
        return False, "feishu disabled"

    receive_id = str(fs_cfg.get("receive_id") or "").strip()
    receive_id_type = str(fs_cfg.get("receive_id_type") or "chat_id").strip()
    if not receive_id:
        return False, "missing receive_id"

    token = get_feishu_tenant_token()
    if not token:
        return False, "missing app_id/app_secret"

    action = str(record.get("action") or "")
    action_label = ACTION_LABELS.get(action, action)
    task_status = str(record.get("task_status") or "")
    ips = ", ".join(record.get("vm_ips") or []) or "无 IP 记录"

    if is_failure_followup or task_status in ("failed", "failure", "request_error"):
        template = "orange"
        title = f"⚠️ 虚拟机{action_label}失败告警"
        result_line = f"失败 ({record.get('detail') or record.get('task_detail') or task_status})"
    elif action == "start":
        template = "green"
        title = "▶ 虚拟机开机执行通知"
        result_line = f"已下发至 XOA (HTTP {record.get('http_status')})"
    elif action == "clean_reboot":
        template = "blue"
        title = "🔄 虚拟机优雅重启执行通知"
        result_line = f"已下发至 XOA (HTTP {record.get('http_status')})"
    else:
        template = "red"
        title = "⚡ 虚拟机强制重启执行通知"
        result_line = f"已下发至 XOA (HTTP {record.get('http_status')})"

    host_ip = str(record.get("host_ip") or "").strip()
    host_name = str(record.get("host_name") or "").strip()
    host_display = f"{host_ip} ({host_name})" if host_ip and host_name and host_name != host_ip else (host_ip or host_name or "未知")

    md_lines = [
        f"**操作类型：** {action_label}",
        f"**执行结果：** {result_line}",
        f"**目标虚拟机：** {record.get('vm_name', '-')}",
        f"**IP 地址：** `{ips}`",
        f"**所属物理机：** `{host_display}`",
        f"**VM UUID：** `{record.get('vm_id', '-')}`",
        f"**操作人：** {record.get('operator', '-')} (`{record.get('client_ip', '-')}`)",
        f"**操作原因：** {record.get('reason', '-')}",
        f"**Task ID：** `{record.get('task_id') or '无'}`",
        f"**操作时间：** {record.get('timestamp', '-')}",
    ]

    card = {
        "config": {"wide_screen_mode": True},
        "header": {
            "template": template,
            "title": {"tag": "plain_text", "content": title},
        },
        "elements": [
            {"tag": "div", "text": {"tag": "lark_md", "content": "\n".join(md_lines)}},
            {"tag": "hr"},
            {
                "tag": "note",
                "elements": [{"tag": "plain_text", "content": "XOA 虚拟机应急运维台 · 自动抄送"}],
            },
        ],
    }

    resp = requests.post(
        "https://open.feishu.cn/open-apis/im/v1/messages",
        params={"receive_id_type": receive_id_type},
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json; charset=utf-8"},
        json={
            "receive_id": receive_id,
            "msg_type": "interactive",
            "content": json.dumps(card, ensure_ascii=False),
        },
        timeout=10,
    )
    data = resp.json()
    if resp.status_code != 200 or data.get("code") != 0:
        return False, f"HTTP {resp.status_code}: {data}"
    return True, str(data.get("data", {}).get("message_id", "ok"))


def notify_feishu_async(record: Dict[str, Any], is_failure_followup: bool = False) -> None:
    """Dispatch Feishu notification in a background thread."""
    if not CONFIG.get("feishu", {}).get("enabled"):
        return

    def _worker() -> None:
        try:
            ok, info = send_feishu_card(record, is_failure_followup=is_failure_followup)
            if not ok:
                print(f"[!] 飞书抄送失败: {info}", flush=True)
        except Exception as exc:
            print(f"[!] 飞书抄送异常: {exc}", flush=True)

    threading.Thread(target=_worker, daemon=True).start()


def update_audit_task_status(task_id: str, task_status: str, detail: str = "") -> None:
    """Update the final task_status for an existing audit record by task_id."""
    if not task_id or not AUDIT_FILE.exists():
        return
    failed_record: Optional[Dict[str, Any]] = None
    with _audit_lock:
        lines = AUDIT_FILE.read_text(encoding="utf-8").splitlines()
        changed = False
        updated_lines: List[str] = []
        for line in lines:
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
                if rec.get("task_id") == task_id and rec.get("task_status") != task_status:
                    rec["task_status"] = task_status
                    rec["task_updated_at"] = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
                    if detail:
                        rec["task_detail"] = detail
                    changed = True
                    if task_status == "failure":
                        failed_record = dict(rec)
                updated_lines.append(json.dumps(rec, ensure_ascii=False))
            except json.JSONDecodeError:
                updated_lines.append(line)
        if changed:
            AUDIT_FILE.write_text("\n".join(updated_lines) + "\n", encoding="utf-8")
    if failed_record:
        notify_feishu_async(failed_record, is_failure_followup=True)


def read_audit_records(limit: int = 100) -> List[Dict[str, Any]]:
    """Read the most recent audit records in reverse chronological order."""
    if not AUDIT_FILE.exists():
        return []
    with _audit_lock:
        lines = AUDIT_FILE.read_text(encoding="utf-8").splitlines()
    records: List[Dict[str, Any]] = []
    for line in reversed(lines):
        if not line.strip():
            continue
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError:
            continue
        if len(records) >= limit:
            break
    return records


def get_client_ip() -> str:
    """Extract requester IP considering reverse-proxy headers."""
    forwarded = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
    return forwarded or (request.remote_addr or "unknown")


@app.route("/")
def index():
    return render_template(
        "index.html",
        allowed_actions=CONFIG.get("allowed_actions", ["hard_reboot", "clean_reboot", "start"]),
        action_labels=ACTION_LABELS,
        ldap_enabled=ldap_enabled(),
    )


@app.route("/api/auth/me", methods=["GET"])
def api_auth_me():
    """Return current session authentication state."""
    return jsonify(
        {
            "ok": True,
            "ldap_enabled": ldap_enabled(),
            "authenticated": bool(current_user()) if ldap_enabled() else True,
            "user": current_user(),
        }
    )


@app.route("/api/auth/login", methods=["POST"])
def api_auth_login():
    """Authenticate user via LDAP and create an HTTP-only session."""
    if not ldap_enabled():
        return jsonify({"ok": True, "user": {"username": "anonymous", "name": "运维人员", "email": ""}})

    payload = request.get_json(silent=True) or {}
    username = str(payload.get("username") or "").strip()
    password = str(payload.get("password") or "")

    user_info, err = authenticate_ldap(username, password)
    now_iso = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
    client_ip = get_client_ip()

    if err or not user_info:
        append_audit_record(
            {
                "timestamp": now_iso,
                "operator": username or "unknown",
                "operator_username": username or "unknown",
                "client_ip": client_ip,
                "vm_id": "",
                "vm_name": "-",
                "vm_ips": [],
                "action": "ldap_login",
                "reason": "LDAP 登录校验",
                "http_status": 401,
                "task_id": "",
                "task_status": "failed",
                "detail": err or "认证失败",
            }
        )
        return jsonify({"ok": False, "error": err or "LDAP 认证失败"}), 401

    session.permanent = True
    session["user"] = {
        "username": user_info["username"],
        "name": user_info["name"],
        "email": user_info.get("email", ""),
        "login_at": now_iso,
    }

    append_audit_record(
        {
            "timestamp": now_iso,
            "operator": f"{user_info['name']} ({user_info['username']})",
            "operator_username": user_info["username"],
            "operator_email": user_info.get("email", ""),
            "client_ip": client_ip,
            "vm_id": "",
            "vm_name": "-",
            "vm_ips": [],
            "action": "ldap_login",
            "reason": "LDAP 登录成功",
            "http_status": 200,
            "task_id": "",
            "task_status": "success",
            "detail": "",
        }
    )
    return jsonify({"ok": True, "user": session["user"]})


@app.route("/api/auth/logout", methods=["POST"])
def api_auth_logout():
    """Clear current user session."""
    session.pop("user", None)
    return jsonify({"ok": True})


@app.route("/api/health", methods=["GET"])
@login_required
def api_health():
    """Check backend and XOA API reachability without exposing token."""
    try:
        resp = xoa_request("GET", "/rest/v0/vms", params={"limit": 1}, timeout=8)
        xoa_ok = resp.status_code == 200
        message = "XOA 连接正常" if xoa_ok else f"XOA 鉴权或接口异常 (HTTP {resp.status_code})"
    except requests.RequestException as exc:
        xoa_ok = False
        message = f"无法连接 XOA: {exc}"

    if xoa_ok and _xoa_token_state.get("expiration", 0) == 0:
        _sync_current_token_metadata()

    token_summary = get_token_status_summary()
    return jsonify(
        {
            "ok": xoa_ok,
            "xoa_url": CONFIG["xoa_url"],
            "allowed_actions": CONFIG.get("allowed_actions", ["hard_reboot", "clean_reboot", "start"]),
            "cooldown_seconds": CONFIG.get("cooldown_seconds", 15),
            "message": message,
            **token_summary,
        }
    )


@app.route("/api/vms", methods=["GET"])
@login_required
def api_list_vms():
    """List VMs from XOA for the ops console."""
    vms, err = fetch_all_vms()
    if err:
        return jsonify({"ok": False, "error": err, "vms": []}), 502
    return jsonify({"ok": True, "vms": vms, "count": len(vms)})


@app.route("/api/vms/<vm_id>", methods=["GET"])
@login_required
def api_get_vm(vm_id: str):
    """Refresh single VM metadata."""
    if not re.fullmatch(r"[A-Za-z0-9_-]+", vm_id):
        return jsonify({"ok": False, "error": "非法 VM ID 格式"}), 400
    detail = fetch_vm_detail(vm_id)
    if not detail:
        return jsonify({"ok": False, "error": "未找到该虚拟机或 XOA 请求失败"}), 404
    if not is_vm_allowed(detail):
        return jsonify({"ok": False, "error": "该虚拟机不在允许操作范围内"}), 403
    host_map = resolve_single_vm_host_map(detail)
    return jsonify({"ok": True, "vm": normalize_vm(detail, host_map=host_map)})


@app.route("/api/vms/<vm_id>/action", methods=["POST"])
@login_required
def api_vm_action(vm_id: str):
    """Execute an allowlisted power action (hard_reboot / clean_reboot / start) on a VM."""
    if not re.fullmatch(r"[A-Za-z0-9_-]+", vm_id):
        return jsonify({"ok": False, "error": "非法 VM ID 格式"}), 400

    payload = request.get_json(silent=True) or {}
    action = str(payload.get("action") or "hard_reboot").strip()
    reason = str(payload.get("reason") or "").strip()
    confirm_text = str(payload.get("confirm_text") or "").strip()

    user = current_user()
    if ldap_enabled() and user:
        operator = f"{user['name']} ({user['username']})" if user["name"] != user["username"] else user["username"]
        operator_username = user["username"]
        operator_email = user.get("email", "")
    else:
        operator = str(payload.get("operator") or "").strip()
        operator_username = operator
        operator_email = ""

    allowed_actions = CONFIG.get("allowed_actions", ["hard_reboot", "clean_reboot", "start"])
    if action not in allowed_actions:
        return jsonify({"ok": False, "error": f"操作 {action} 未被允许"}), 403
    if not operator:
        return jsonify({"ok": False, "error": "缺少操作人身份"}), 400
    if not reason:
        return jsonify({"ok": False, "error": "请填写操作原因（如 OOM 死机 / 业务恢复开机）"}), 400

    detail = fetch_vm_detail(vm_id)
    if not detail:
        return jsonify({"ok": False, "error": "未从 XOA 查询到目标虚拟机，无法执行操作"}), 404
    if not is_vm_allowed(detail):
        return jsonify({"ok": False, "error": "该虚拟机被策略禁止通过本平台操作"}), 403

    vm_info = normalize_vm(detail, host_map=resolve_single_vm_host_map(detail))
    valid_confirm_tokens = {vm_info["name_label"], vm_info["id"], vm_info["uuid"], *vm_info["ips"]}
    valid_confirm_tokens.discard("")
    if confirm_text not in valid_confirm_tokens:
        return jsonify(
            {
                "ok": False,
                "error": "二次确认校验失败：请输入准确的目标虚拟机名称或 IP 地址",
            }
        ), 400

    cooldown = int(CONFIG.get("cooldown_seconds", 15))
    now_mono = time.monotonic()
    with _cooldown_lock:
        last_ts = _last_action_ts.get(vm_id, 0.0)
        elapsed = now_mono - last_ts
        if elapsed < cooldown:
            remain = max(1, int(cooldown - elapsed))
            return jsonify(
                {
                    "ok": False,
                    "error": f"冷却保护中：该虚拟机刚执行过操作，请 {remain} 秒后再试",
                }
            ), 429
        _last_action_ts[vm_id] = now_mono

    xoa_path = f"/rest/v0/vms/{vm_id}/actions/{action}"
    now_iso = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
    client_ip = get_client_ip()

    try:
        resp = xoa_request("POST", xoa_path, timeout=20)
    except requests.RequestException as exc:
        err_record = {
            "timestamp": now_iso,
            "operator": operator,
            "operator_username": operator_username,
            "operator_email": operator_email,
            "client_ip": client_ip,
            "vm_id": vm_info["id"],
            "vm_name": vm_info["name_label"],
            "vm_ips": vm_info["ips"],
            "host_ip": vm_info["host_ip"],
            "host_name": vm_info["host_name"],
            "action": action,
            "reason": reason,
            "http_status": 0,
            "task_id": "",
            "task_status": "request_error",
            "detail": str(exc),
        }
        append_audit_record(err_record)
        notify_feishu_async(err_record)
        return jsonify({"ok": False, "error": f"调用 XOA 接口失败: {exc}"}), 502

    task_id = ""
    resp_data: Any = None
    try:
        resp_data = resp.json()
        if isinstance(resp_data, dict):
            task_id = str(resp_data.get("taskId") or resp_data.get("id") or "")
    except ValueError:
        resp_data = resp.text[:300]

    ok = resp.status_code in (200, 202, 204)
    task_status = "pending" if resp.status_code == 202 else ("success" if ok else "failed")

    action_record = {
        "timestamp": now_iso,
        "operator": operator,
        "operator_username": operator_username,
        "operator_email": operator_email,
        "client_ip": client_ip,
        "vm_id": vm_info["id"],
        "vm_name": vm_info["name_label"],
        "vm_ips": vm_info["ips"],
        "host_ip": vm_info["host_ip"],
        "host_name": vm_info["host_name"],
        "action": action,
        "reason": reason,
        "http_status": resp.status_code,
        "task_id": task_id,
        "task_status": task_status,
        "detail": "" if ok else str(resp_data)[:300],
    }
    append_audit_record(action_record)
    notify_feishu_async(action_record)

    if not ok:
        return jsonify(
            {
                "ok": False,
                "error": f"XOA 拒绝或执行失败 (HTTP {resp.status_code}): {resp_data}",
                "http_status": resp.status_code,
            }
        ), 502

    return jsonify(
        {
            "ok": True,
            "http_status": resp.status_code,
            "task_id": task_id,
            "vm": vm_info,
            "action": action,
            "message": f"已向 XOA 下发 {ACTION_LABELS.get(action, action)} 指令",
        }
    )


@app.route("/api/tasks/<task_id>", methods=["GET"])
@login_required
def api_task_status(task_id: str):
    """Poll XOA asynchronous task state."""
    if not re.fullmatch(r"[A-Za-z0-9_-]+", task_id):
        return jsonify({"ok": False, "error": "非法 Task ID 格式"}), 400

    try:
        resp = xoa_request("GET", f"/rest/v0/tasks/{task_id}", timeout=10)
    except requests.RequestException as exc:
        return jsonify({"ok": False, "error": f"查询任务失败: {exc}"}), 502

    if resp.status_code == 404:
        return jsonify({"ok": True, "status": "completed_or_expired", "raw": None})

    if resp.status_code != 200:
        return jsonify({"ok": False, "error": f"HTTP {resp.status_code}: {resp.text[:200]}"}), 502

    data = resp.json()
    status = str(data.get("status") or "unknown") if isinstance(data, dict) else "unknown"
    if status in ("success", "failure"):
        detail = ""
        if status == "failure" and isinstance(data, dict):
            detail = str(data.get("result") or data.get("message") or "")[:300]
        update_audit_task_status(task_id, status, detail=detail)

    return jsonify({"ok": True, "status": status, "raw": data})


@app.route("/api/ping", methods=["POST"])
@login_required
def api_ping():
    """Run a quick 2-packet ICMP ping to help ops check if a VM is reachable."""
    payload = request.get_json(silent=True) or {}
    ip_str = str(payload.get("ip") or "").strip()
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        if ip_obj.version != 4:
            return jsonify({"ok": False, "error": "仅支持 IPv4 探测"}), 400
    except ValueError:
        return jsonify({"ok": False, "error": "无效的 IPv4 地址"}), 400

    is_win = platform.system().lower() == "windows"
    cmd = ["ping", "-n", "2", "-w", "1000", str(ip_obj)] if is_win else ["ping", "-c", "2", "-W", "1", str(ip_obj)]

    start = time.monotonic()
    res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=8)
    elapsed_ms = int((time.monotonic() - start) * 1000)
    reachable = res.returncode == 0
    return jsonify(
        {
            "ok": True,
            "ip": str(ip_obj),
            "reachable": reachable,
            "elapsed_ms": elapsed_ms,
        }
    )


@app.route("/api/audit", methods=["GET"])
@login_required
def api_audit():
    """Return recent VM action audit logs."""
    try:
        limit = min(max(int(request.args.get("limit", 100)), 1), 500)
    except ValueError:
        limit = 100
    return jsonify({"ok": True, "records": read_audit_records(limit=limit)})


def _start_token_renewal_loop() -> None:
    """Start background daemon checking XOA token expiration periodically."""
    if os.environ.get("XOA_DISABLE_BG_THREADS") == "1":
        return

    def _loop() -> None:
        time.sleep(5)
        interval_sec = max(300, int(CONFIG.get("token_check_interval_hours", 6)) * 3600)
        while True:
            try:
                ensure_valid_xoa_token(force=False)
            except Exception as exc:
                print(f"[!] XOA Token 巡检线程异常: {exc}", flush=True)
            time.sleep(interval_sec)

    threading.Thread(target=_loop, daemon=True).start()


_start_token_renewal_loop()


if __name__ == "__main__":
    if not CONFIG["xoa_token"]:
        print("[!] 警告: 未配置 xoa_token，请检查 config.json 或环境变量 XOA_TOKEN")
    print(f"[*] XOA 虚拟机应急重启台启动中: http://{CONFIG['host']}:{CONFIG['port']}")
    print(f"[*] 后端对接 XOA: {CONFIG['xoa_url']} | 允许操作: {CONFIG['allowed_actions']}")
    print(f"[*] LDAP 认证: {'启用 (' + CONFIG['ldap']['server_url'] + ')' if ldap_enabled() else '未启用'}")
    app.run(host=CONFIG["host"], port=int(CONFIG["port"]), threaded=True)
