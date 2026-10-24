"""Public loader: protected bytes arrive only over stdin after owner verification."""
import base64
import hashlib
import io
import json
import resource
import sys
import zipfile

resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
raw = sys.stdin.buffer.read(20001)
if len(raw) > 20000:
    raise SystemExit(2)
package = base64.b64decode(raw, validate=True)
if len(package) > 12288:
    raise SystemExit(2)
with zipfile.ZipFile(io.BytesIO(package)) as archive:
    entries = archive.infolist()
    if (len(entries) != 2 or {v.filename for v in entries} != {'source.py', 'configuration.json'}
            or any(v.compress_type != zipfile.ZIP_STORED or v.file_size > 8192 for v in entries)):
        raise SystemExit(2)
    source = archive.read('source.py')
    configuration = json.loads(archive.read('configuration.json'))
# Runtime plaintext is deliberately accessible to its own authorized program.
namespace = {'__name__': '__artifact__', 'CONFIGURATION': configuration, 'SOURCE_BYTES': source}
exec(compile(source, '<verified-artifact>', 'exec'), namespace)
result = namespace['main']()
print(json.dumps({'result': result, 'source_sha256': hashlib.sha256(source).hexdigest(),
                  'runtime_can_read_own_code': namespace.get('READ_OWN_CODE') == source,
                  'core_dump_limit': list(resource.getrlimit(resource.RLIMIT_CORE)),
                  'swap_max': open('/sys/fs/cgroup/memory.swap.max').read().strip()}))
