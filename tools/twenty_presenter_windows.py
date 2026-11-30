"""Host two presentation-owned Chromium windows in one X11 window on WSLg."""

import ctypes
import ctypes.util
import json
import re
import subprocess
import sys
import time
import tkinter
from contextlib import contextmanager
from uuid import uuid4


def x_window(title):
    # Look up the exact, unguessable title of a browser window owned by this invocation.
    end = time.monotonic() + 4
    while time.monotonic() < end:
        found = subprocess.run(
            ['xwininfo', '-name', title + ' - Google Chrome for Testing'],
            capture_output=True,
            text=True,
            timeout=2,
        )
        if found.returncode == 0:
            info = found.stdout
            break
        time.sleep(0.05)
    else:
        raise RuntimeError('timed out identifying the owned browser window')
    match = re.search(r'^xwininfo: Window id: (0x[0-9a-f]+) ', info, re.M)
    if not match:
        raise ValueError('presentation browser window unavailable')
    return int(match[1], 16)


@contextmanager
def alongside(pages):
    run = uuid4().hex
    titles = [page.title() for page in pages]
    ids = []
    try:
        for i, page in enumerate(pages):
            title = f'ChakraView-Window-{run}-{i}'
            page.evaluate('title => document.title = title', title)
            ids.append(x_window(title))
    finally:
        for page, title in zip(pages, titles):
            page.evaluate('title => document.title = title', title)
    if len(set(ids)) != 2:
        raise ValueError('two distinct presentation windows required')
    width, height = pages[0].evaluate('[screen.availWidth, screen.availHeight]')
    with subprocess.Popen(
        [sys.executable, '-m', 'tools.twenty_presenter_windows'],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    ) as child:
        try:
            child.stdin.write(json.dumps([ids, min(1880, width - 32), min(1000, height - 80)]) + '\n')
            child.stdin.flush()
            import select

            if not select.select([child.stdout], [], [], 10)[0]:
                raise RuntimeError('presentation window did not initialize')
            line = child.stdout.readline()
            if not line:
                raise RuntimeError('presentation window stopped before geometry verification')
            receipt = json.loads(line)
            yield receipt
        finally:
            child.stdin.close()
            try:
                child.wait(timeout=4)
            except subprocess.TimeoutExpired:
                child.terminate()


def host():
    ids, width, height = json.loads(sys.stdin.readline())
    if len(set(ids)) != 2 or not 900 <= width <= 1880 or not 500 <= height <= 1000:
        raise ValueError('unsupported presentation layout')
    x = ctypes.CDLL(ctypes.util.find_library('X11'))
    x.XOpenDisplay.restype = ctypes.c_void_p
    display = ctypes.c_void_p(x.XOpenDisplay(None))
    if not display:
        raise RuntimeError('X11 display unavailable')
    root = tkinter.Tk()
    # One borderless presentation canvas. The two children retain their native browser controls.
    root.overrideredirect(True)
    root.title('CHAKRAVYUH · Twenty CRM and ChakraView')
    root.geometry(f'{width}x{height}+8+8')
    root.minsize(900, 500)
    end = time.monotonic() + 3
    while time.monotonic() < end:
        root.update()
        if root.winfo_viewable() and root.winfo_width() >= 900 and root.winfo_height() >= 500:
            break
        time.sleep(0.04)
    else:
        raise RuntimeError('presentation host has no usable native geometry')
    parent = ctypes.c_ulong(root.winfo_id())
    children = [ctypes.c_ulong(identity) for identity in ids]
    for child in children:
        x.XReparentWindow(display, child, parent, 0, 0)
        x.XMapWindow(display, child)

    def resize(event=None):
        if event and event.widget != root:
            return
        w, h = root.winfo_width(), root.winfo_height()
        if w < 2 or h < 1:
            return
        for i, child in enumerate(children):
            x.XMoveResizeWindow(display, child, i * (w // 2), 0, w // 2, h)
        x.XSync(display, False)

    resize()
    # Read actual child geometry from X11 before calling the layout successful.
    info = subprocess.check_output(
        ['xwininfo', '-id', hex(parent.value), '-children'], text=True, timeout=5
    )
    bounds = []
    for i, identity in enumerate(ids):
        row = next(line for line in info.splitlines() if line.strip().startswith(hex(identity) + ' '))
        w, h, left, top = map(int, re.search(r'  (\d+)x(\d+)\+(\d+)\+(\d+)\s', row).groups())
        if (
            left != i * (root.winfo_width() // 2)
            or w != root.winfo_width() // 2
            or top
            or h != root.winfo_height()
        ):
            raise RuntimeError('native presenter window placement unverified')
        bounds.append(dict(left=left, top=top, width=w, height=h))
    print(json.dumps(bounds), flush=True)
    root.bind('<Configure>', resize)
    root.createfilehandler(sys.stdin, tkinter.READABLE, lambda *_: root.quit())
    root.mainloop()


if __name__ == '__main__':
    host()
