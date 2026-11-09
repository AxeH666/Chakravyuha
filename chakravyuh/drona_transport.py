"""Explicitly approved HTTPS chat-completions transport with durable call caps.

No default provider, credentials, network call or automatic retry. Provider
selection and redacted-data approval remain an owner decision (PA-01).
"""
import hashlib
import base64
import http.client
import multiprocessing
import os
from pathlib import Path
import re
import sqlite3
import ssl
import threading
import time
from urllib.parse import urlsplit

from chakravyuh import backup_store as files, runtime
from chakravyuh.drona import DronaError, decode
from chakravyuh.evidence import canonical
from chakravyuh.drona_receipts import redacted_response, usage_record
from chakravyuh import drona_cost

FIELDS = {"provider", "model", "endpoint", "data_policy_approval", "owner_approved", "max_calls",
          "max_input_bytes", "max_output_tokens", "deadline_seconds", "secret_file"}
# The request remains bounded by max_input_bytes/max_output_tokens. Provider
# responses may include verbose reasoning/details around a small JSON answer;
# 16 KiB was too small for a 2,048-token DeepSeek reply. This larger local read
# bound is still finite and rejects anything beyond it as truncated.
MAX_RESPONSE_BYTES = 262144
MAX_PACKET_BYTES = 400000


def configuration(value):
    if (not isinstance(value, dict) or not FIELDS <= set(value)
            or set(value) - FIELDS - {'cost_policy', 'request_options'} or value["owner_approved"] is not True):
        raise DronaError("explicit owner approval/configuration required")
    if (not isinstance(value["provider"], str) or not re.fullmatch(r"[a-z0-9_.-]{1,64}", value["provider"])
            or not isinstance(value["model"], str) or not re.fullmatch(r"[a-zA-Z0-9_./:-]{1,160}", value["model"])
            or not isinstance(value["data_policy_approval"], str) or not 1 <= len(value["data_policy_approval"]) <= 256):
        raise DronaError("provider/model/data approval missing")
    for field, low, high in (("max_calls", 1, 1000), ("max_input_bytes", 512, 16384),
                             ("max_output_tokens", 64, 8192), ("deadline_seconds", 1, 120)):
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
    options = value.get('request_options', {})
    if (not isinstance(options, dict) or set(options) - {'reasoning', 'reasoning_effort', 'service_tier', 'context_length_exceeded_behavior', 'response_format'}
            or ('reasoning' in options and options['reasoning'] not in ({'effort': 'low'}, {'effort': 'none'}))
            or ('reasoning_effort' in options and options['reasoning_effort'] not in ('low', 'high', 'max', 'none'))
            or ('service_tier' in options and options['service_tier'] != 'default')
            or ('context_length_exceeded_behavior' in options and options['context_length_exceeded_behavior'] != 'error')
            or ('response_format' in options and options['response_format'] != {'type':'json_object'})):
        raise DronaError('unsupported bounded request options')
    if value['provider'] == 'sarvam':
        # Sarvam's DeepSeek route bills reasoning as completion tokens and
        # counts them against max_tokens, so the effort must be declared in the
        # approved configuration. The unified `reasoning` option is rejected
        # because it would duplicate the same control.
        if 'reasoning' in options or options.get('reasoning_effort') not in ('none', 'low', 'high', 'max'):
            raise DronaError('Sarvam requires explicit reasoning_effort')
    if 'cost_policy' in value: drona_cost.validate(value['cost_policy'], value)
    elif value['provider'] != 'local-protocol-fixture' or endpoint.hostname not in {'localhost', '127.0.0.1'}:
        raise DronaError('external provider requires explicit currency policy')
    return decode(canonical(value), 4096)  # detach nested approved policy/options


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
        self.db.execute("CREATE TABLE IF NOT EXISTS receipts(attempt INTEGER PRIMARY KEY, state TEXT NOT NULL, request TEXT NOT NULL, result TEXT)")
        if 'cost_policy' in self.config:
            self.db.execute('CREATE TABLE IF NOT EXISTS currency(id INTEGER PRIMARY KEY CHECK(id=1), reserved INTEGER NOT NULL, halt_reason TEXT)')
            self.db.execute('INSERT OR IGNORE INTO currency VALUES(1,0,NULL)')

    def reserve(self, payload):
        if not isinstance(payload, bytes) or len(payload) > self.config["max_input_bytes"]:
            raise DronaError("bounded request body required for every attempt")
        value = decode(payload, self.config["max_input_bytes"])
        policy = self.config.get('cost_policy')
        if policy: drona_cost.validate_request(value, self.config)
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                if policy:
                    if self.db.execute("SELECT 1 FROM receipts WHERE state='pending_unknown' LIMIT 1").fetchone():
                        raise DronaError('prior paid attempt unresolved; no overlapping paid calls')
                    changed = self.db.execute('UPDATE currency SET reserved=reserved+? WHERE id=1 AND halt_reason IS NULL AND reserved+?<=?',
                        (policy['reservation_nano_usd'], policy['reservation_nano_usd'], policy['limit_nano_usd'])).rowcount
                    if not changed: raise DronaError('currency ceiling exhausted or provider accounting halted')
                changed = self.db.execute("UPDATE budget SET attempts=attempts+1 WHERE id=1 AND configuration=? AND attempts<?",
                    (self.fingerprint, self.config["max_calls"])).rowcount
                if not changed: raise DronaError("approved call budget exhausted")
                attempt = self.db.execute("SELECT attempts FROM budget WHERE id=1").fetchone()[0]
                # One transaction reserves cost exposure and records the exact
                # bounded body before any worker/network activity can begin.
                self.db.execute("INSERT INTO receipts VALUES(?, 'pending_unknown', ?, NULL)",
                                (attempt, payload.decode("utf-8")))
                self.db.execute("COMMIT")
                return attempt
            except Exception:
                self.db.execute("ROLLBACK"); raise

    def finish(self, attempt, result):
        with self.lock:
            self.db.execute('BEGIN IMMEDIATE')
            try:
                if 'cost_policy' in self.config:
                    result = dict(result, cost=drona_cost.receipt(result.get('usage', {}), self.config))
                    if result['cost']['halt_reason']:
                        self.db.execute('UPDATE currency SET halt_reason=? WHERE id=1', (result['cost']['halt_reason'],))
                updated = self.db.execute("UPDATE receipts SET state='finished',result=? WHERE attempt=? AND state='pending_unknown'",
                                          (canonical(result).decode(), attempt))
                if updated.rowcount != 1: raise DronaError("provider receipt identity/state mismatch")
                self.db.execute('COMMIT')
            except Exception:
                self.db.execute('ROLLBACK'); raise
            if result.get('cost', {}).get('halt_reason'): raise DronaError('provider accounting bound violated')

    def close(self): self.db.close()


def _headers(provider, key):
    """Bearer is the OpenAI-compatible form; Sarvam also requires its native key header."""
    headers = {"Authorization": "Bearer " + key, "Content-Type": "application/json"}
    if provider == "sarvam":
        headers["api-subscription-key"] = key
    return headers


def _request_child(pipe, endpoint, key, payload, timeout, ca_file, provider=None):
    """A separate owned process bounds DNS/TLS/read time by the parent deadline."""
    connection = None
    try:
        url = urlsplit(endpoint)
        context = ssl.create_default_context(cafile=ca_file)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        connection = http.client.HTTPSConnection(url.hostname, url.port or 443, context=context, timeout=timeout)
        connection.request("POST", url.path, body=payload,
            headers=_headers(provider, key))
        response = connection.getresponse()
        # No redirect, environment proxy, tool execution, streaming or retries.
        raw = response.read(MAX_RESPONSE_BYTES + 1)
        pipe.send_bytes(canonical({"status": response.status, "body": base64.b64encode(raw).decode(),
                                   "truncated": len(raw) > MAX_RESPONSE_BYTES}))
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
            "max_tokens": self.config["max_output_tokens"], "stream": False, "n": 1,
            **drona_cost.request_options(self.config)})
        if len(payload) > self.config["max_input_bytes"]: raise DronaError("approved input bound exceeded")
        key = files.private(Path(self.config["secret_file"])).read_text().strip()
        if not re.fullmatch(r"[A-Za-z0-9_.~+/-]{16,510}={0,2}", key) or key.encode() in payload:
            raise DronaError("invalid or exposed provider credential")
        attempt = self.budget.reserve(payload)  # failures/crashes consume attempts
        record = {"attempt": attempt, "started_utc_ns": time.time_ns(),
                  "started_monotonic_ns": time.monotonic_ns(), "outcome": "unknown",
                  "usage": {"status": "UNKNOWN"}, "worker_started": False,
                  "provider_response_received": False, "worker_cleanup_verified": False}
        receive = send = child = None
        try:
            context = multiprocessing.get_context("spawn")
            receive, send = context.Pipe(duplex=False)
            child = context.Process(target=_request_child, args=(send, self.config["endpoint"], key,
                payload, self.config["deadline_seconds"], self.fixture_ca,
                self.config["provider"]), daemon=True)
            child.start(); send.close(); record["worker_started"] = True
            record["outcome"] = "deadline_or_worker_failure"
            if not receive.poll(self.config["deadline_seconds"]): raise DronaError("absolute provider deadline")
            packet = decode(receive.recv_bytes(MAX_PACKET_BYTES), MAX_PACKET_BYTES)
            if "transport_error" in packet:
                record["outcome"] = "transport_error"
                raise DronaError("provider transport unverified")
            raw = base64.b64decode(packet["body"], validate=True)
            sanitized = redacted_response(raw, key, truncated=packet["truncated"])
            record.update(provider_response_received=True, http_status=packet["status"],
                          response_truncated=packet["truncated"], response=sanitized,
                          outcome="response_rejected")
            if packet["status"] != 200 or packet["truncated"] or sanitized["credential_echo_redacted"]:
                raise DronaError("provider response unverified")
            response = decode(raw, MAX_RESPONSE_BYTES)
            record["usage"] = usage_record(response)
            choices = response["choices"]
            if (not isinstance(choices, list) or len(choices) != 1 or choices[0].get("finish_reason") != "stop"
                    or choices[0]["message"].get("tool_calls") or choices[0]["message"].get("function_call")):
                raise ValueError("provider completion incomplete or requested tools")
            content = choices[0]["message"]["content"]
            if not isinstance(content, str) or key in content: raise ValueError("provider content or credential echo")
            record["outcome"] = "content_returned_for_schema_validation"
            return content
        except (ValueError, KeyError, TypeError, AttributeError) as error:
            raise DronaError("provider completion unverified") from error
        finally:
            try:
                if receive: receive.close()
                if send: send.close()
                if child and record["worker_started"]:
                    if child.is_alive(): child.terminate()
                    child.join(timeout=1)
                    if child.is_alive(): child.kill(); child.join(timeout=1)
                    record["worker_cleanup_verified"] = not child.is_alive()
                    record["worker_exit_code"] = child.exitcode
                    child.close()
                else:
                    record["worker_cleanup_verified"] = child is None or child.pid is None
            finally:
                record["finished_monotonic_ns"] = time.monotonic_ns()
                # Receipt failure suppresses successful return; pending remains
                # unknown after a crash. It never causes an automatic retry.
                self.budget.finish(attempt, record)
