"""Process-local grant challenges and non-extending Linux live dispatch deadlines."""
import ctypes
import os
import threading
import time
import uuid

from chakravyuh.response_broker import BrokerDenied


class Timespec(ctypes.Structure):
    _fields_ = [('seconds', ctypes.c_long), ('nanoseconds', ctypes.c_long)]


class TimerSpec(ctypes.Structure):
    _fields_ = [('interval', Timespec), ('value', Timespec)]


def change_monitor():
    """Linux timerfd ABI on the pinned linux/amd64 PoC platform."""
    libc = ctypes.CDLL(None, use_errno=True)
    fd = libc.timerfd_create(time.CLOCK_REALTIME, os.O_NONBLOCK | os.O_CLOEXEC)
    if fd < 0:
        raise OSError(ctypes.get_errno(), 'authority clock monitor unavailable')
    spec = TimerSpec(Timespec(0, 0), Timespec(time.time_ns() // 10**9 + 3600, 0))
    # TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET. No clock-setting capability.
    if libc.timerfd_settime(fd, 1 | 2, ctypes.byref(spec), None) < 0:
        error = ctypes.get_errno()
        os.close(fd)
        raise OSError(error, 'authority clock monitor could not arm')
    return os.fdopen(fd, 'rb', buffering=0)


class DeadlineEpoch:
    def __init__(self):
        self.lock = threading.Lock()
        self.monitor = None
        self.nonce = None

    def close(self):
        with self.lock:
            self._invalidate()

    def _invalidate(self):
        if self.monitor is not None:
            self.monitor.close()
        self.monitor = self.nonce = None

    def _sample(self):
        if os.getpid() != self.pid:
            self._invalidate()
            raise BrokerDenied('clock monitor belongs to another process')
        before = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
        wall = time.time_ns()
        after = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
        # A nonblocking FileIO returns None on EAGAIN. Read errors include ECANCELED.
        try:
            changed = self.monitor.read(8) is not None
        except OSError:
            changed = True
        if (changed or after < before or before < self.last_boot
                or wall - before < self.offset_floor or wall - after > self.offset_ceiling):
            self._invalidate()
            raise BrokerDenied('clock continuity lost; fresh owner grant required')
        self.offset_floor = max(self.offset_floor, wall - after)
        self.offset_ceiling = min(self.offset_ceiling, wall - before)
        self.last_boot = after
        return wall, after

    def challenge(self):
        with self.lock:
            if self.nonce:
                try:
                    self._sample()
                    return self.nonce
                except BrokerDenied:
                    pass
            self.monitor = change_monitor()
            self.pid = os.getpid()
            self.start_boot = self.last_boot = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
            self.start_wall = time.time_ns()
            self.offset_floor = self.start_wall - time.clock_gettime_ns(time.CLOCK_BOOTTIME)
            self.offset_ceiling = self.start_wall - self.start_boot
            self._sample()
            self.nonce = uuid.uuid4().hex
            return self.nonce

    def check(self, nonce, expires):
        with self.lock:
            if self.nonce is None or self.nonce != nonce:
                raise BrokerDenied('fresh owner grant for this process required')
            wall, boot = self._sample()
            if wall >= expires or boot - self.start_boot >= expires - self.start_wall:
                raise BrokerDenied('signed live authority elapsed')
