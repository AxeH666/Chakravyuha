"""Bounded DNS admission and absolute socket deadlines for synchronous TLS I/O.

Only DNS is delegated: a timed-out resolver cannot send a later HTTP request.
Closing transport is never evidence that a protected database effect was fenced.
"""

import concurrent.futures
import http.client
import socket
import select
import threading
import time
from contextlib import contextmanager


class Exhausted(OSError):
    pass


class HeaderReader:
    """Bound status/request line plus all headers before reading bounded bodies."""
    def __init__(self, stream):
        self.stream, self.total = stream, 0

    def readline(self, limit=-1):
        row = self.stream.readline(8193 if limit < 0 else min(limit, 8193))
        self.total += len(row)
        if len(row) > 8192 or self.total > 16384:
            raise http.client.LineTooLong('bounded HTTP headers')
        return row

    def __getattr__(self, name):
        return getattr(self.stream, name)


class Response(http.client.HTTPResponse):
    def begin(self):
        self.fp = HeaderReader(self.fp)
        return super().begin()


class _Clock:
    def __init__(self):
        self.changed = threading.Condition()
        self.active = set()
        threading.Thread(target=self.run, name='chakra-io-deadlines', daemon=True).start()

    def run(self):
        while True:
            with self.changed:
                now = time.monotonic()
                for item in tuple(self.active):
                    if item.until <= now:
                        item.expired = True
                        # shutdown interrupts another thread's read/handshake;
                        # close alone does not reliably interrupt a blocking read.
                        if item.socket is not None:
                            try: item.socket.shutdown(socket.SHUT_RDWR)
                            except OSError: pass
                            item.socket.close()
                        self.active.remove(item)
                delay = min((item.until-now for item in self.active), default=1)
                self.changed.wait(max(.001, min(delay, 1)))


_clock = None
_clock_lock = threading.Lock()


def clock():
    global _clock
    with _clock_lock:
        if _clock is None: _clock = _Clock()
        return _clock


class Deadline:
    def __init__(self, seconds):
        self.clock = clock()
        self.until = time.monotonic()+seconds
        self.socket, self.expired = None, False
        with self.clock.changed:
            if len(self.clock.active) >= 64: raise Exhausted('transport capacity exhausted')
            self.clock.active.add(self)
            self.clock.changed.notify()

    def remaining(self):
        value = self.until-time.monotonic()
        if value <= 0 or self.expired: raise TimeoutError('absolute transport deadline')
        return value

    def bind(self, sock):
        with self.clock.changed:
            self.remaining()
            self.socket = sock
            sock.settimeout(self.remaining())

    def rearm(self, seconds):
        with self.clock.changed:
            self.remaining()
            self.until = time.monotonic()+seconds
            self.clock.changed.notify()

    def close(self):
        with self.clock.changed:
            self.clock.active.discard(self)
            self.socket = None
            self.clock.changed.notify()


_resolvers = concurrent.futures.ThreadPoolExecutor(max_workers=2, thread_name_prefix='chakra-dns')
_resolver_slots = threading.BoundedSemaphore(2)


def addresses(host, port, deadline, family=socket.AF_UNSPEC):
    # Waiters are the already bounded request workers, not executor submissions.
    # Three legitimate admissions may briefly overlap two fast lookups; do not
    # fail the third merely because the other two have not returned yet.
    if not _resolver_slots.acquire(timeout=deadline.remaining()): raise Exhausted('resolver capacity exhausted')
    try:
        future = _resolvers.submit(socket.getaddrinfo, host, port, family=family, type=socket.SOCK_STREAM)
    except BaseException:
        _resolver_slots.release()
        raise
    future.add_done_callback(lambda _: _resolver_slots.release())
    return future.result(timeout=deadline.remaining())


class HTTPSConnection(http.client.HTTPSConnection):
    """Whole request deadline includes DNS, TLS, headers and response body."""
    response_class = Response

    def __init__(self, host, port=None, *, context, timeout=.8, unix_path=None, family=socket.AF_UNSPEC, deadline=None):
        super().__init__(host, port, context=context, timeout=timeout)
        self.deadline = deadline if deadline is not None else Deadline(timeout)
        self.unix_path = unix_path
        self.family = family
        self.receiving, self.received = False, None

    def connect(self):
        if self._tunnel_host: raise ValueError('transport tunnel unsupported')
        choices = [(socket.AF_UNIX, socket.SOCK_STREAM, 0, '', self.unix_path)] if self.unix_path else addresses(self.host, self.port, self.deadline, self.family)
        last = None
        for family, kind, protocol, _, address in choices:
            raw = socket.socket(family, kind, protocol)
            secured = None
            try:
                if family in (socket.AF_INET, socket.AF_INET6): raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                self.deadline.bind(raw)
                raw.connect(address)
                # Bind the SSL socket before its explicit blocking handshake;
                # wrap_socket otherwise detaches raw before we can cancel TLS.
                secured = self._context.wrap_socket(raw, server_hostname=self.host, do_handshake_on_connect=False)
                self.deadline.bind(secured)
                secured.do_handshake()
                self.sock = secured
                return
            except (OSError, ValueError) as error:
                last = error
                raw.close()
                if secured is not None: secured.close()
        raise last or OSError('no resolved address')

    def getresponse(self):
        # http.client internally calls close() for HTTP/1.0 and Connection:close
        # after headers, while its makefile still owns the readable socket.
        # Keep the absolute deadline active through that response body.
        self.receiving = True
        try:
            self.received = super().getresponse()
            return self.received
        finally:
            self.receiving = False

    def close(self):
        if self.receiving:
            super().close()
            return
        try:
            if self.received is not None: self.received.close()
            super().close()
        finally:
            self.deadline.close()

    def release_response(self):
        """Detach a finished request deadline; never reuse an incomplete body."""
        response = self.received
        if (self.sock is None or response is None or response.will_close
                or not response.isclosed() or response.length not in (None, 0)):
            return False
        with self.deadline.clock.changed:
            try:
                self.deadline.remaining()
            except TimeoutError:
                # The caller already consumed and validated this response.
                # Expiry during cleanup forbids reuse; it must not replace a
                # completed result with an exception or trigger any replay.
                return False
            response.close()
            self.received = None
            self.deadline.close()
        return True


class HTTPSPool:
    """Small endpoint/certificate-bound pool; no tokens, decisions or retries.

    A request owns its connection exclusively. Waiting consumes the same absolute
    deadline as DNS/TLS/body I/O. Idle connections have no live request deadline.
    Connection reuse never establishes that a database/Vault effect was fenced.
    """
    def __init__(self, host, port, context, *, max_size=3, unix_path=None,
                 idle_seconds=2, max_age=30, max_uses=64):
        if type(max_size) is not int or not 1 <= max_size <= 3:
            raise ValueError('bounded pool size required')
        if not (0 < idle_seconds <= 2 and 0 < max_age <= 30
                and type(max_uses) is int and 1 <= max_uses <= 64):
            raise ValueError('bounded connection lifetime required')
        self.host, self.port, self.context = host, port, context
        self.unix_path = unix_path
        self.idle_seconds, self.max_age, self.max_uses = idle_seconds, max_age, max_uses
        self.slots = threading.BoundedSemaphore(max_size)
        self.admission = threading.BoundedSemaphore(max_size + 8)
        self.lock = threading.Lock()
        self.idle, self.closed = [], False

    def matches(self, host, port, context, unix_path=None):
        return ((host, port, unix_path) == (self.host, self.port, self.unix_path)
                and context is self.context)

    @contextmanager
    def connection(self, timeout):
        if not self.admission.acquire(blocking=False):
            raise Exhausted('connection pool wait capacity exhausted')
        deadline = connection = None
        acquired = False
        entry = None
        try:
            deadline = Deadline(timeout)
            acquired = self.slots.acquire(timeout=deadline.remaining())
            if not acquired: raise Exhausted('connection pool deadline exhausted')
            with self.lock:
                if self.closed: raise Exhausted('connection pool closed')
                now = time.monotonic()
                while self.idle:
                    candidate = self.idle.pop()
                    conn, born, returned, uses = candidate
                    try:
                        ready = (now - born < self.max_age and now - returned < self.idle_seconds and uses < self.max_uses
                            and conn.sock is not None and not conn.sock.pending()
                            and not select.select([conn.sock], [], [], 0)[0])
                    except (OSError, ValueError): ready = False
                    if ready:
                        entry = candidate; connection = conn
                        break
                    conn.close()
            if connection is None:
                connection = HTTPSConnection(self.host, self.port, context=self.context,
                    timeout=deadline.remaining(), family=socket.AF_INET, deadline=deadline,
                    unix_path=self.unix_path)
                entry = (connection, time.monotonic(), 0, 0)
            else:
                connection.deadline = deadline
                connection.timeout = deadline.remaining()
                deadline.bind(connection.sock)
            yield connection
            if connection.release_response():
                with self.lock:
                    if not self.closed:
                        self.idle.append((connection, entry[1], time.monotonic(), entry[3]+1))
                        connection = None
        finally:
            if connection is not None: connection.close()
            if deadline is not None: deadline.close()
            if acquired: self.slots.release()
            self.admission.release()

    def close(self):
        # Active requests finish within their existing deadline, then close on
        # return. Closing idle transport is not a claim of authority revocation.
        with self.lock:
            self.closed = True
            idle, self.idle = self.idle, []
        for connection, *_ in idle: connection.close()
