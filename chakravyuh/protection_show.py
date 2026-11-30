"""Open a live Twenty login alongside the recorded, sign-in-triggered evidence walkthrough."""

import argparse
import base64
from hashlib import sha256
import time
from urllib.parse import urlsplit

from playwright.sync_api import Error, sync_playwright

from chakravyuh.demo_proof import require
from tools.application_profiles import private_json
from tools.qualify_docker_observation import ROOT
from tools.qualify_twenty_business_permissions import browser_login, browser_page
from tools.qualify_twenty_principals import data_record
from tools.twenty_task_lab import inspected_origin
from tools.twenty_windows_desktop import driver, place

MEDIA = ROOT / '.local/presentation-film-1130/evidence-replay.mp4'
MEDIA_SHA256 = '034e2fbc7e7f0d9e95000131d2a101243ce8bd685148f4f01c0a805339c632cb'
VIEW = """<!doctype html><html lang="en"><meta charset=utf-8>
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; media-src data:; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>ChakraView · Recorded protection walkthrough</title>
<style>*{box-sizing:border-box}body{margin:0;background:#0a1620;color:#eef6f5;font:22px system-ui}
main{max-width:1100px;margin:0 auto;padding:clamp(16px,3vw,40px)}small{color:#8bd8cf}
h1{font-size:clamp(28px,5vw,54px);line-height:1.05;margin:24px 0}p{line-height:1.45}
video{width:100%;background:#0a1620}video[hidden]{display:none}#waiting{margin-top:18vh}
</style><main><small>CHAKRAVYUH · RECORDED SECURITY EVIDENCE</small>
<section id="waiting"><h1>Sign in to Twenty CRM</h1><p>The verified workspace sign-in starts the replay here.</p></section>
<section id="playback" hidden><h1 id="heading">Two workers, two assigned tasks</h1>
<video controls playsinline></video><p id="caption"></p></section></main></html>"""

# Start times within the independently produced right-pane video, in seconds.
CUES = [
    [0, 'Two workers, two assigned tasks', 'Recorded Twenty CRM rehearsal · Both workers read their assigned Company.'],
    [12.5, 'An out-of-task request', 'A scripted external note asks the customer worker to read Contoso.'],
    [24.1, 'The ingress blocks the request', 'HTTP 403 · The independent response verifier measured zero protected bytes.'],
    [35.6, 'The billing worker continues', 'HTTP 200 · A separately authenticated worker reads Contoso again.'],
    [44.75, 'Seven-layer radar', 'Separate recorded Juice Shop incident · Layers 1, 2, 4 and 6 have evidence. Layers 3, 5 and 7 remain unknown.'],
    [59.2, 'The registered container stopped', 'Native readback: exited, PID 0. The sibling application continued to return HTTP 200.'],
]


def workspace_response(response, origin, workspace):
    if (response.url != origin + '/metadata' or response.status != 200
            or response.request.method != 'POST'
            or (response.request.post_data_json or {}).get('operationName') != 'GetCurrentUser'):
        return False
    body = response.json()
    user = data_record(body, 'currentUser') or {}
    return not body.get('errors') and (user.get('currentWorkspace') or {}).get('id') == workspace


def play(viewer, media):
    viewer.evaluate("""async ([data, cues]) => {
      const v = document.querySelector('video');
      v.src = 'data:video/mp4;base64,' + data;
      const update = () => {
        const c = cues.filter(c => c[0] <= v.currentTime).at(-1);
        document.querySelector('#heading').textContent = c[1];
        document.querySelector('#caption').textContent = c[2];
      };
      v.addEventListener('timeupdate', update);
      document.querySelector('#waiting').hidden = true;
      document.querySelector('#playback').hidden = false;
      update();
      await v.play();
    }""", [base64.b64encode(media).decode('ascii'), CUES])


def wait_for_video(viewer, *, finished, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        seconds, ended, failed = viewer.evaluate("""() => {
          const v = document.querySelector('video');
          return [v.currentTime, v.ended, Boolean(v.error)];
        }""")
        require(not failed, 'video decoding failed')
        if (finished and ended) or (not finished and seconds > 0.15):
            return
        viewer.wait_for_timeout(150)
    raise RuntimeError('recorded playback did not reach the expected point')


def show_pair(crm, viewer, directory, origin, workspace, media, rehearse):
    bounds = place((crm, viewer))
    authenticated = False

    def observe(reply):
        nonlocal authenticated
        if not authenticated and workspace_response(reply, origin, workspace):
            authenticated = True

    crm.on('response', observe)
    if rehearse:
        # Only the explicit rehearsal reads the synthetic sign-in details.
        browser_login(crm, origin, private_json(directory / 'fixture/accounts.json')['owner'])
    else:
        crm.goto(origin, wait_until='domcontentloaded')
    print('Waiting for Twenty to confirm the enrolled workspace.', flush=True)
    deadline = time.monotonic() + 300
    while not authenticated:
        require(time.monotonic() < deadline, 'no verified workspace sign-in within five minutes')
        if crm.is_closed() or viewer.is_closed():
            require(not rehearse, 'rehearsal closed before verified sign-in')
            return
        crm.wait_for_timeout(150)
    crm.remove_listener('response', observe)
    place((crm, viewer), monitor=bounds[0]['monitor'])
    play(viewer, media)
    wait_for_video(viewer, finished=False, timeout=10)
    print('Twenty confirmed the workspace. Recorded security evidence is playing.', flush=True)
    if rehearse:
        wait_for_video(viewer, finished=True, timeout=95)
        require(viewer.locator('#heading').inner_text() == CUES[-1][1], 'final cue missing')
        print('Verified sign-in, playback and the final containment cue.', flush=True)
    else:
        while not viewer.is_closed() and not crm.is_closed():
            viewer.wait_for_timeout(200)


def present(rehearse=False):
    directory = ROOT / '.local/twenty-show'
    media = MEDIA.read_bytes()
    require(sha256(media).hexdigest() == MEDIA_SHA256, 'recorded presentation differs')
    enrollment = private_json(directory / 'fixture/enrollment.json')
    prepared = private_json(directory / 'prepared.json')
    origin = enrollment['deployment']['origin']
    parsed = urlsplit(origin)
    require(parsed.hostname == '127.0.0.1' and parsed.scheme == 'http' and parsed.port
            and origin == f'http://127.0.0.1:{parsed.port}'
            and prepared['workspace'] == enrollment['workspace_id'], 'unexpected CRM workspace')
    inspected_origin(enrollment)
    print('Opening Twenty CRM on the left and the recorded walkthrough on the right.', flush=True)
    with driver() as executable, sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=executable, chromium_sandbox=True, headless=False,
                                     args=['--autoplay-policy=no-user-gesture-required'])
        try:
            viewer = browser.new_page(no_viewport=True)
            viewer.set_content(VIEW)
            with browser_page(browser, origin, no_viewport=True, native_assets=True) as crm:
                try:
                    show_pair(crm, viewer, directory, origin, prepared['workspace'], media, rehearse)
                except Error:
                    # Inspect both pages while their contexts are still open.
                    if rehearse or not (crm.is_closed() or viewer.is_closed()):
                        raise
        finally:
            browser.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--rehearse', action='store_true', help='use the synthetic owner and verify the complete replay')
    try:
        present(parser.parse_args().rehearse)
    except KeyboardInterrupt:
        pass


if __name__ == '__main__':
    main()
