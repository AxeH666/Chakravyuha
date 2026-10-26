cd /home/axehe/chakravyuha-pr40
git rev-parse HEAD                       # must print 2b689eb1ed6092cb5db70f91f18811a3d03b97a1
git status --porcelain                   # must be empty (committed bytes == reviewed bytes)
git diff --stat ab8ec0f91f8f9e6b61b05794ef2114c366f42b09..HEAD
git diff --name-status ab8ec0f91f8f9e6b61b05794ef2114c366f42b09..HEAD
# No threshold/contract/budget drift:
git diff ab8ec0f91..HEAD -- contracts policy chakravyuh/drona_transport.py   # expect empty
# Head-bound source hashes (compare to validation.json:20-23):
sha256sum chakravyuh/drona_auth_recovery.py chakravyuh/drona_setup.py \
          tests/test_drona_evaluation.py tests/test_drona_setup.py
# Focused suites (hermetic; no docker/provider/network):
/home/axehe/chakravyuha/.venv/bin/python -m unittest discover -s tests -p test_drona_evaluation.py -v   # 20 OK
/home/axehe/chakravyuha/.venv/bin/python -m unittest discover -s tests -p test_drona_setup.py -v        # 7 OK
/home/axehe/chakravyuha/.venv/bin/python -m py_compile chakravyuh/drona_auth_recovery.py chakravyuh/drona_setup.py
# Regression outside the focused pair:
/home/axehe/chakravyuha/.venv/bin/python -m unittest discover -s tests -v                               # no regressions
# Secret scan over the PR content:
git diff ab8ec0f91..HEAD | grep -nE 'fw_[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{8}|ghp_|AKIA|BEGIN [A-Z ]{0,20}PRIVATE KEY|Bearer [A-Za-z0-9]'
