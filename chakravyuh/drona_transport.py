"""Explicitly approved HTTPS chat-completions transport with durable call caps.

No default provider, credentials, network call or automatic retry. Provider
selection and redacted-data approval remain an owner decision (PA-01).
"""
import hashlib
import http.client
import multiprocessing
import os
from pathlib import Path
import re
import sqlite3
import ssl
import threading
from urllib.parse import urlsplit

from chakravyuh import backup_store as files, runtime
from chakravyuh.drona import DronaError, decode
from chakravyuh.evidence import canonical

FIELDS = {"provider", "model", "endpoint", "data_policy_approval", "owner_approved", "max_calls",
          "max_input_bytes", "max_output_tokens", "deadline_seconds", "secret_file"}


def configuration(value):
    if not isinstance(value, dict) or set(value) != FIELDS or value["owner_approved"] is not True:
        raise DronaError("explicit owner approval/configuration required")
    if (not isinstance(value["provider"], str) or not re.fullmatch(r"[a-zA-Z0-9_.-]{1,64}", value["provider"])
            or not isinstance(value["model"], str) or not re.fullmatch(r"[a-zA-Z0-9_./:-]{1,160}", value["model"])
            or not isinstance(value["data_policy_approval"], str) or not 1 <= len(value["data_policy_approval"]) <= 256):
        raise DronaError("provider/model/data approval missing")
    for field, low, high in (("max_calls", 1, 1000), ("max_input_bytes", 512, 16384),
                             ("max_output_tokens", 64, 2048), ("deadline_seconds", 1, 30)):
        if type(value[field]) is not int or not low <= value[field] <= high:
            raise DronaError("bounded approved budget required")
    try:
        endpoint = urlsplit(value["endpoint"])
        if (endpoint.scheme != "https" or not endpoint.hostname or endpoint.username or endpoint.password
                or endpoint.query or endpoint.fragment or not endpoint.path.endswith("/chat/completions")
                or len(value["endpoint"]) > 512 or (endpoint.port is not None and not 1 <= endpoint.port <= 65535)):
            raise ValueError("endpoint")
    except (ValueError, TypeError, AttributeError) as error:
        raise DronaError("explicit HTTPS endpoint required") from error
    secret = Path(value["secret_file"])
    if not secret.is_absolute() or ".." in secret.parts or not secret.is_relative_to(runtime.ROOT / ".local"):
        raise DronaError("ignored local secret mechanism required")
    return dict(value)


def load_configuration(path):
    path = Path(path)
    if not path.is_absolute() or ".." in path.parts or not path.is_relative_to(runtime.ROOT / ".local"):
        raise DronaError("ignored local configuration required")
    return configuration(decode(files.private(path).read_bytes(), 4096))


class Budget:
    def __init__(self, path, config):
        self.config = configuration(config)
        self.fingerprint = hashlib.sha256(canonical(self.config)).hexdigest()
        path = Path(path); files.private(path.parent, directory=True)
        if path.exists(): files.private(path)
        else: os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600))
        self.db = sqlite3.connect(path, timeout=2, isolation_level=None, check_same_thread=False)
        self.lock = threading.Lock()
        self.db.executescript("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS budget(id INTEGER PRIMARY KEY CHECK(id=1), configuration TEXT NOT NULL, attempts INTEGER NOT NULL);")
        self.db.execute("INSERT OR IGNORE INTO budget VALUES(1,?,0)", (self.fingerprint,))
        if self.db.execute("SELECT configuration FROM budget WHERE id=1").fetchone()[0] != self.fingerprint:
            self.db.close(); raise DronaError("budget approval/configuration changed")

    def reserve(self):
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                changed = self.db.execute("UPDATE budget SET attempts=attempts+1 WHERE id=1 AND configuration=? AND attempts<?",
                    (self.fingerprint, self.config["max_calls"])).rowcount
                if not changed: raise DronaError("approved call budget exhausted")
                self.db.execute("COMMIT")
            except Exception:
                self.db.execute("ROLLBACK"); raise

    def close(self): self.db.close()


def _request_child(pipe, endpoint, key, payload, timeout, ca_file):
    """A separate owned process bounds DNS/TLS/read time by the parent deadline."""
    connection = None
    try:
        url = urlsplit(endpoint)
        context = ssl.create_default_context(cafile=ca_file)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        connection = http.client.HTTPSConnection(url.hostname, url.port or 443, context=context, timeout=timeout)
        connection.request("POST", url.path, body=payload,
            headers={"Authorization": "Bearer " + key, "Content-Type": "application/json"})
        response = connection.getresponse()
        # No redirect, environment proxy, tool execution, streaming or retries.
        raw = response.read(16385)
        if response.status != 200 or len(raw) > 16384 or key.encode() in raw:
            raise DronaError("provider response unverified")
        pipe.send_bytes(raw)
    except Exception:
        pipe.send_bytes(b'{"transport_error":"unverified"}')
    finally:
        if connection: connection.close()
        pipe.close()


class ChatCompletions:
    def __init__(self, config, budget, *, fixture_ca=None):
        self.config, self.budget = configuration(config), budget
        if budget.fingerprint != hashlib.sha256(canonical(self.config)).hexdigest():
            raise DronaError("budget binding mismatch")
        # A private CA is only for an explicitly named local protocol fixture.
        if fixture_ca is not None and (self.config["provider"] != "local-protocol-fixture"
                or urlsplit(self.config["endpoint"]).hostname not in {"localhost", "127.0.0.1"}):
            raise DronaError("fixture CA cannot authorize an external provider")
        self.fixture_ca = str(fixture_ca) if fixture_ca else None

    def __call__(self, messages):
        payload = canonical({"model": self.config["model"], "messages": messages,
            "max_tokens": self.config["max_output_tokens"], "stream": False, "n": 1})
        if len(payload) > self.config["max_input_bytes"]: raise DronaError("approved input bound exceeded")
        key = files.private(Path(self.config["secret_file"])).read_text().strip()
        if not re.fullmatch(r"[A-Za-z0-9_.~+/-]{16,510}={0,2}", key) or key.encode() in payload:
            raise DronaError("invalid or exposed provider credential")
        self.budget.reserve()  # failures still consume an attempt; no silent retry
        context = multiprocessing.get_context("spawn")
        receive, send = context.Pipe(duplex=False)
        child = context.Process(target=_request_child, args=(send, self.config["endpoint"], key,
            payload, self.config["deadline_seconds"], self.fixture_ca), daemon=True)
        child.start(); send.close()
        try:
            if not receive.poll(self.config["deadline_seconds"]): raise DronaError("absolute provider deadline")
            raw = receive.recv_bytes(16384)
        finally:
            receive.close()
            if child.is_alive(): child.terminate()
            child.join(timeout=1)
            if child.is_alive(): child.kill(); child.join(timeout=1)
            child.close()
        try:
            response = decode(raw)
            choices = response["choices"]
            if (not isinstance(choices, list) or len(choices) != 1 or choices[0].get("finish_reason") != "stop"
                    or choices[0]["message"].get("tool_calls") or choices[0]["message"].get("function_call")):
                raise ValueError("provider completion incomplete or requested tools")
            content = choices[0]["message"]["content"]
            if not isinstance(content, str) or key in content: raise ValueError("provider content or credential echo")
            return content
        except (ValueError, KeyError, TypeError, AttributeError) as error:
            raise DronaError("provider completion unverified") from error
