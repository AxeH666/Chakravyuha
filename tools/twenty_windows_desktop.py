"""Launch a dedicated Windows Chrome through Playwright's private pipe and verify both desktop windows."""

import base64
from contextlib import contextmanager
import json
import os
from pathlib import Path
import subprocess
from uuid import uuid4

from chakravyuh.demo_proof import require

HERE = Path(__file__).resolve().parent
POWERSHELL = '/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe'
CHROME = r'C:\Program Files\Google\Chrome\Application\chrome.exe'


def powershell(code):
    encoded = base64.b64encode(code.encode('utf-16le')).decode('ascii')
    result = subprocess.run(
        [POWERSHELL, '-NoProfile', '-NonInteractive', '-EncodedCommand', encoded],
        capture_output=True,
        timeout=30,
    )
    if result.returncode:
        raise RuntimeError('Windows presenter failed its desktop or executable checks')
    return result.stdout.decode('utf-8-sig').strip()


@contextmanager
def driver():
    # The driver package stays in the pinned virtualenv. No debugging listener or existing browser profile is used.
    powershell(
        r"""
$ErrorActionPreference='Stop'
foreach ($file in @(@('C:\Program Files\nodejs\node.exe','OpenJS Foundation','33B1BC1A8ACA11FD5A4F2699E51019C63C0AF30CF437701D07AF69BE7706771B'),
                     @('C:\Program Files\Google\Chrome\Application\chrome.exe','Google LLC','5C42E0C8ADAE2ED504D99E9F5333F3BECD68186806CFF31016EDF7C03551A2DE'))) {
    $sig=Get-AuthenticodeSignature -LiteralPath $file[0]
    if ((Get-FileHash -LiteralPath $file[0] -Algorithm SHA256).Hash -ne $file[2]) { throw 'Presenter binary changed' }
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.GetNameInfo('SimpleName',$false) -ne $file[1]) {
        throw 'Unexpected presenter executable'
    }
}
"""
    )
    previous = os.environ.get('PLAYWRIGHT_NODEJS_PATH')
    os.environ['PLAYWRIGHT_NODEJS_PATH'] = str(HERE / 'windows_playwright_node.sh')
    try:
        yield CHROME
    finally:
        if previous is None:
            os.environ.pop('PLAYWRIGHT_NODEJS_PATH', None)
        else:
            os.environ['PLAYWRIGHT_NODEJS_PATH'] = previous


def place(pages, monitor=None):
    browser = pages[0].context.browser
    session = browser.new_browser_cdp_session()
    try:
        processes = session.send('SystemInfo.getProcessInfo')['processInfo']
        (pid,) = [row['id'] for row in processes if row['type'] == 'browser']
    finally:
        session.detach()
    require(type(pid) is int and pid > 0, 'missing native presentation browser')
    marker = 'ChakraView-' + uuid4().hex
    titles = [page.title() for page in pages]
    try:
        for i, page in enumerate(pages):
            page.evaluate('value => document.title = value', f'{marker}-{i}')
        script = (HERE / 'twenty_desktop_windows.ps1').read_text()
        monitor_data = base64.b64encode((monitor or '').encode()).decode('ascii')
        parameters = f"$browserPid={pid}\n$marker='{marker}'\n$monitorBase64='{monitor_data}'\n"
        result = json.loads(powershell(parameters + script))
        require(len(result) == 2 and all(r['visible'] for r in result), 'Windows presentation unavailable')
    finally:
        for page, title in zip(pages, titles):
            page.evaluate('value => document.title = value', title)
    return result
