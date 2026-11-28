"""Prepare the pinned, isolated AOSP API 35 APK tools."""

import argparse
from base64 import b64decode
from hashlib import sha256
from pathlib import Path
from urllib.request import urlopen


SOURCE = 'https://android.googlesource.com/platform/prebuilts/sdk/+/refs/tags/android-15.0.0_r1/'
ARTIFACTS = (
    ('35/public/android.jar', 'platforms/android-35/android.jar',
     'ee568219aa3754977207a8fd849fdbf3a299658dd26dd0907d39ca830587f8aa'),
    ('tools/linux/bin/aapt2', 'build-tools/35.0.0/aapt2',
     '0f4474300b737e9bf68fcb3cbb3338c958e51899e3be93c6f429b3aae0ca48df'),
    ('tools/linux/bin/d8', 'build-tools/35.0.0/d8',
     'b773a721be3d4988dea9660815a9e441b76100e5b0f5c72b5893cfadadc76c6f'),
    ('tools/linux/bin/zipalign', 'build-tools/35.0.0/zipalign',
     'db322ca007a4ceac0e34688ad896a6ba95166334324c3d8c9db30c4e73d6cf1b'),
    ('tools/linux/bin/apksigner', 'build-tools/35.0.0/apksigner',
     'b47549e373b895ce6ca620d0c7887e674d9615ffa837a86ac601dcfd04adb0f0'),
    ('tools/linux/lib/d8.jar', 'build-tools/35.0.0/lib/d8.jar',
     '875fab053a6d1bce99751d7a529fa7f80e408550275a2919d76fa4cea56d5819'),
    ('tools/linux/lib/apksigner.jar', 'build-tools/35.0.0/lib/apksigner.jar',
     '9469c60e5e40fc5c44a2f2338509cb6600cdf065e9b50f9fa3ca6c5be5bae6a9'),
    ('tools/linux/lib64/libc++.so', 'build-tools/35.0.0/lib64/libc++.so',
     'a7292b027ec262cefed580771f063f12d06bf9f40ccd50b3d1f57ffedc1d962e'),
)
MAX_BASE64_BYTES = 64 * 1024 * 1024


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('destination', type=Path)
    args = parser.parse_args()
    args.destination.mkdir(mode=0o700)
    for source, destination, expected in ARTIFACTS:
        path = args.destination / destination
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with urlopen(SOURCE + source + '?format=TEXT', timeout=30) as response:
            encoded = response.read(MAX_BASE64_BYTES + 1)
        if len(encoded) > MAX_BASE64_BYTES:
            raise RuntimeError(f'Android build artifact exceeds size bound: {source}')
        payload = b64decode(encoded, validate=True)
        if sha256(payload).hexdigest() != expected:
            raise RuntimeError(f'Android build artifact checksum mismatch: {source}')
        with path.open('xb') as file:
            file.write(payload)
        path.chmod(0o700 if '/bin/' in source else 0o600)
    print(args.destination)


if __name__ == '__main__':
    main()
