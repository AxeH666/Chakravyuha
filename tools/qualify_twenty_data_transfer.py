"""Verify attachment and CSV export authorization on an owned Twenty lab."""

import argparse
import base64
from contextlib import closing, contextmanager
import csv
from fcntl import LOCK_EX, LOCK_NB, flock
from hashlib import sha256
import http.client
import io
import json
import os
from pathlib import Path
import re
import time
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

from chakravyuh.attempts import AttemptLedger
from chakravyuh.evidence import canonical
from tools.application_profiles import private_json
from tools.qualify_docker_observation import ROOT, write
from tools.qualify_twenty_business_permissions import (OBJECTS, assignment, check_member,
    checked, configure_field)
from tools.qualify_twenty_principals import NativeRefusal, TwentyPrincipalLab, data_record, identifier
from tools.twenty_principal_lab import inventory, run


CREATE_UPLOAD = ('mutation Upload($name:String!,$size:Float!,$field:String!){'
                 'createFileUpload(filename:$name,size:$size,fileFolder:FilesField,'
                 'fieldMetadataId:$field){fileId uploadUrl contentType expiresAt}}')
FINISH_UPLOAD = ('mutation UploadFinished($id:String!){completeFileUpload(fileId:$id)'
                 '{id size url}}')
ATTACHMENT_FIELDS = 'id name targetCompanyId file{fileId label url}'
ATTACHMENT_QUERY = 'query Attachment($id:UUID!){attachment(filter:{id:{eq:$id}}){' + ATTACHMENT_FIELDS + '}}'
CREATE_ATTACHMENT = ('mutation Add($input:AttachmentCreateInput!){createAttachment(data:$input){'
                     + ATTACHMENT_FIELDS + '}}')
EXPORT = ('subscription Export($input:CreateRecordExportInput!){'
          'exportRecords(input:$input){id progress errorMessage downloadPath filename}}')
FILE_LIMIT = 65536


def local_link(lab, value, route):
    origin = urlsplit(lab.origin)
    url = urlsplit(value)
    try:
        query = parse_qs(url.query, strict_parsing=True, max_num_fields=1)
        token, = query['token']
    except (KeyError, ValueError):
        raise NativeRefusal('unexpected native transfer target') from None
    checked((not url.scheme and not url.netloc or
             (url.scheme, url.netloc) == (origin.scheme, origin.netloc))
            and url.path == route and not url.fragment
            and re.fullmatch(r'[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+', token),
            'unexpected native transfer target')
    return route + '?token=' + token


def token_expiry(path, bound_seconds):
    # Claims provide the sample schedule. Native allow and refuse responses prove the effect.
    try:
        token, = parse_qs(urlsplit(path).query, strict_parsing=True)['token']
    except (KeyError, ValueError):
        raise NativeRefusal('unexpected native link lifetime') from None
    middle = token.split('.')[1]
    payload = json.loads(base64.urlsafe_b64decode(middle + '=' * (-len(middle) % 4)))
    expiry, created = payload['exp'], payload['iat']
    checked(type(expiry) is int and type(created) is int and expiry - created == bound_seconds
            and 0 < expiry - time.time() <= bound_seconds + 1, 'unexpected native link lifetime')
    return expiry


def wait_after(expiry):
    remaining = expiry + 0.3 - time.time()
    deadline = time.monotonic() + max(0, remaining)
    while time.monotonic() < deadline:
        time.sleep(min(max(0, deadline - time.monotonic()), 1))


def connection(lab):
    origin = urlsplit(lab.origin)
    checked(origin.scheme == 'http' and origin.netloc == f'127.0.0.1:{origin.port}'
            and not origin.path and not origin.query and not origin.fragment,
            'owned loopback origin required')
    return http.client.HTTPConnection(origin.hostname, origin.port, timeout=8)


def put_file(lab, path, content):
    with closing(connection(lab)) as conn:
        conn.request('PUT', path, content, {'Content-Type': 'application/octet-stream'})
        response = conn.getresponse()
        body = response.read(FILE_LIMIT + 1)
        checked(len(body) <= FILE_LIMIT, 'native upload response exceeded its bound')
        return response.status, body


def retain_body(lab, label, body):
    receipts = lab.attempt.path.with_suffix('.bodies')
    receipts.mkdir(mode=0o700, exist_ok=True)
    write(receipts / (label + '.bin'), body)
    return sha256(body).hexdigest()


def transfer_read(lab, operation, path, content, *, session=None, denied=()):
    status, error, raw, elapsed = lab.request('GET', path, token=session)
    if denied:
        good = status in denied and isinstance(error, dict) and content.rstrip() not in raw
    else:
        good = status == 200 and raw == content
    row = {'operation': operation, 'http': status, 'elapsed_ms': elapsed, 'check': good,
           'receipt_sha256': retain_body(lab, operation, raw)}
    if not denied and good:
        row['exact_bytes'] = len(raw)
    lab.step(**row)
    checked(good, f'{operation} native transfer result differs')
    return row


def core_operation(lab, operation, query, variables, session):
    status, body, _, elapsed = lab.request('POST', '/graphql', {'query': query, 'variables': variables}, session)
    result = data_record(body, operation)
    errors = (body or {}).get('errors') or []
    good = status == 200 and isinstance(result, dict) and not errors
    lab.step(operation=operation, http=status, elapsed_ms=elapsed, error_count=len(errors), check=good)
    checked(good, f'{operation} native authorization result differs')
    return result


def attachment_link(lab, attachment, session):
    row = core_operation(lab, 'attachment', ATTACHMENT_QUERY, {'id': attachment['id']}, session)
    checked(row['id'] == attachment['id'] and row['name'] == attachment['name']
            and row['targetCompanyId'] == attachment['targetCompanyId'], 'attachment identity differs')
    item, = row['file']
    checked(item['fileId'] == attachment['file_id'] and item['label'] == attachment['name'],
            'attachment file identity differs')
    return local_link(lab, item['url'], '/file/files-field/' + attachment['file_id'])


def add_attachment(lab, member, company, field, *, upload=put_file):
    name = 'synthetic-attachment-' + uuid4().hex[:12] + '.txt'
    contents = ('Twenty owned attachment ' + uuid4().hex + '\n').encode()
    lab.attempt.update(expected_attachment_sha256=retain_body(lab, 'expected_attachment', contents))
    params = {'name': name, 'size': len(contents), 'field': field}
    target = lab.metadata('createFileUpload', CREATE_UPLOAD, params, member)
    file_id = identifier(target['fileId'])
    route = '/file-upload/' + file_id
    upload_path = local_link(lab, target['uploadUrl'], route)
    checked(target['contentType'] == 'application/octet-stream', 'stock upload content type differs')
    status, body = upload(lab, route, contents)
    refused = status == 403 and contents not in body
    lab.step(operation='upload_without_capability', http=status, check=refused)
    checked(refused, 'unclaimed upload authorization refusal unverified')
    status, body = upload(lab, upload_path, contents)
    lab.step(operation='upload_with_capability', http=status, check=status == 204 and not body)
    checked(status == 204 and not body, 'authorized upload failed')
    result = lab.metadata('completeFileUpload', FINISH_UPLOAD, {'id': file_id}, member)
    checked(result['id'] == file_id and result['size'] == len(contents), 'file completion differs')
    full = local_link(lab, result['url'], '/file/files-field/' + file_id)
    transfer_read(lab, 'completed_file_get', full, contents)
    fields = {'name': name, 'targetCompanyId': company,
              'file': [{'fileId': file_id, 'label': name}]}
    row = core_operation(lab, 'createAttachment', CREATE_ATTACHMENT, {'input': fields}, member)
    checked(row['name'] == name and row['targetCompanyId'] == company,
            'created attachment relation differs')
    return {'id': identifier(row['id']), 'file_id': file_id, 'name': name,
            'targetCompanyId': company, 'contents': contents, 'upload_parameters': params}


def record_export(lab, label, session, params, *, denied=False):
    started = time.monotonic()
    with closing(connection(lab)) as conn:
        conn.request('POST', '/metadata', canonical({'query': EXPORT, 'variables': {'input': params}}),
                     {'Content-Type': 'application/json', 'Accept': 'text/event-stream',
                      'Authorization': 'Bearer ' + session})
        response = conn.getresponse()
        checked(response.status == 200 and response.getheader('Content-Type') == 'text/event-stream',
                'stock export stream unavailable')
        progresses = []
        total = 0
        while total <= FILE_LIMIT and time.monotonic() - started < 35:
            line = response.readline(FILE_LIMIT + 1)
            total += len(line)
            checked(total <= FILE_LIMIT, 'export stream exceeded its bound')
            if not line:
                break
            if not line.startswith(b'data: '):
                continue
            value = json.loads(line[6:])
            errors = value.get('errors') or []
            record = data_record(value, 'exportRecords')
            if errors or isinstance(record, dict) and record.get('errorMessage'):
                codes = [entry.get('extensions', {}).get('code') for entry in errors]
                good = denied and codes == ['FORBIDDEN'] and record is None
                lab.step(operation=label, http=response.status, progress=progresses,
                         elapsed_ms=(time.monotonic() - started) * 1000,
                         error_count=len(errors), check=good)
                checked(good, f'{label} export authorization result differs')
                return None
            checked(isinstance(record, dict), 'unexpected native export event')
            progresses.append(record['progress'])
            if record.get('downloadPath'):
                export_id = identifier(record['id'])
                result = local_link(lab, record['downloadPath'], '/file/record-export/' + export_id)
                good = not denied and record['progress'] == 100
                lab.step(operation=label, http=response.status, progress=progresses,
                         elapsed_ms=(time.monotonic() - started) * 1000, check=good)
                checked(good, f'{label} native export completion differs')
                return result
    lab.step(operation=label, progress=progresses, check=False)
    raise NativeRefusal('export stream ended without a native terminal outcome')


def csv_read(lab, label, route, session, company, *, revenue=None, denied=()):
    status, error, raw, elapsed = lab.request('GET', route, token=session)
    if denied:
        good = (status in denied and isinstance(error, dict)
                and all(value.encode() not in raw for value in company.values()))
    else:
        rows = list(csv.reader(io.StringIO(raw.decode('utf-8-sig')))) if status == 200 else []
        columns = ['Id', 'Name']
        record = [company['id'], company['name']]
        if revenue is not None:
            columns.extend(('Annual Revenue / Amount', 'Annual Revenue / Currency'))
            record.extend((str(revenue), 'USD'))
        good = rows == [columns, record]
    observation = {'operation': label, 'http': status, 'elapsed_ms': elapsed, 'check': good,
                   'receipt_sha256': retain_body(lab, label, raw)}
    if good and not denied:
        observation.update(exact_rows=1, bytes=len(raw))
    lab.step(**observation)
    checked(good, f'{label} native CSV retrieval differs')


@contextmanager
def scoped_role(lab, owner, member, enrolled, role_id):
    """Assign the measured role and restore the enrolled original on every exit."""
    original, = enrolled['roles']
    try:
        assignment(lab, owner, enrolled['member_id'], role_id)
        check_member(lab, member, enrolled, role_id)
        yield
    finally:
        assignment(lab, owner, enrolled['member_id'], original['id'])


def set_flags(lab, owner, role, flags):
    observed = lab.metadata('upsertPermissionFlags',
        'mutation Flags($input:UpsertPermissionFlagsInput!){'
        'upsertPermissionFlags(upsertPermissionFlagsInput:$input){flag roleId}}',
        {'input': {'roleId': role, 'permissionFlagKeys': flags}}, owner)
    checked({(row['flag'], row['roleId']) for row in observed} == {(flag, role) for flag in flags},
            'transfer permission flags differ')


def qualify(lab):
    enrollment = private_json(lab.directory / 'enrollment.json')
    accounts = private_json(lab.directory / 'accounts.json')
    checked(enrollment['deployment'] == lab.fixture, 'owned enrollment differs')
    file_seconds = lab.fixture.get('file_token_lifetime_seconds')
    checked(file_seconds == 20, 'the matched short native file-token profile is required')
    owner = lab.login(accounts['owner'])['token']
    member = lab.login(accounts['business'])['token']
    other_session = lab.login(accounts['business'])['token']
    checked(member != other_session and owner not in (member, other_session), 'separate native sessions required')
    enrolled = enrollment['principals']['business']
    original, = enrolled['roles']
    check_member(lab, member, enrolled, original['id'])
    check_member(lab, other_session, enrolled, original['id'])
    metadata = lab.metadata('objects', OBJECTS, token=owner)
    objects = {edge['node']['nameSingular']: edge['node'] for edge in metadata['edges']}
    attachment_field, = [item for item in objects['attachment']['fieldsList']
                         if item['name'] == 'file' and item['type'] == 'FILES']
    company_object = objects['company']
    company_fields = {entry['name']: identifier(entry['id']) for entry in company_object['fieldsList']}
    company = lab.company_workflow(member)
    limited = lab.role(owner, 'Data transfer control ' + uuid4().hex[:8], user=True)
    lab.permit_company_reads(owner, limited)
    configure_field(lab, owner, limited, identifier(company_object['id']), company_fields['annualRevenue'])
    set_flags(lab, owner, limited, ['EXPORT_CSV'])
    attachment = add_attachment(lab, member, company['id'], identifier(attachment_field['id']))
    content = attachment['contents']
    file_route = '/file/files-field/' + attachment['file_id']
    marker = (100000 + uuid4().int % 900000) * 1000000
    status, _ = lab.rest('PATCH', '/rest/companies/' + company['id'], member,
        {'annualRevenue': {'amountMicros': marker, 'currencyCode': 'USD'}})
    checked(status == 200, 'authorized export field seed failed')
    params = {'objectMetadataId': identifier(company_object['id']), 'fieldMetadataIds': [company_fields['name']],
              'filter': {'id': {'eq': company['id']}}}
    full_params = params | {'fieldMetadataIds': [company_fields['name'], company_fields['annualRevenue']]}
    normal = record_export(lab, 'member_export_ready', member, params)
    csv_read(lab, 'export_requires_session', normal, None, company, denied=(401, 403))
    csv_read(lab, 'export_bound_to_native_request_session', normal, other_session, company, denied=(403,))
    csv_read(lab, 'member_csv_exact', normal, member, company)
    csv_read(lab, 'member_csv_once', normal, member, company, denied=(404, 409))
    full = record_export(lab, 'full_member_export_ready', member, full_params)
    csv_read(lab, 'full_member_csv_exact', full, member, company, revenue=marker // 1000000)
    stale = record_export(lab, 'prechange_export_ready', member, full_params)
    expirant = record_export(lab, 'expiry_export_ready', owner, params)
    csv_expires = token_expiry(expirant, 60)
    link = attachment_link(lab, attachment, member)
    file_expires = token_expiry(link, file_seconds)
    transfer_read(lab, 'attachment_without_link', file_route, content, denied=(403,))
    transfer_read(lab, 'member_attachment_link_exact', link, content)

    with scoped_role(lab, owner, member, enrolled, limited):
        lab.metadata('createFileUpload', CREATE_UPLOAD, attachment['upload_parameters'], member, expect_denied=True)
        transfer_read(lab, 'existing_file_link_after_role_change', link, content)
        csv_read(lab, 'prior_export_after_role_change', stale, member, company, denied=(403,))
        narrowed = record_export(lab, 'narrowed_export_ready', member, params)
        csv_read(lab, 'narrowed_member_csv_name', narrowed, member, company)
        set_flags(lab, owner, limited, [])
        record_export(lab, 'member_without_export_permission', member, params, denied=True)

    check_member(lab, member, enrolled, original['id'])
    wait_after(file_expires)
    transfer_read(lab, 'expired_original_file_link', link, content, denied=(403,))
    renewed = attachment_link(lab, attachment, owner)
    transfer_read(lab, 'fresh_owner_link_same_file', renewed, content)
    wait_after(csv_expires)
    csv_read(lab, 'expired_csv_token', expirant, owner, company, denied=(403,))
    fresh = record_export(lab, 'owner_fresh_export_ready', owner, params)
    csv_read(lab, 'owner_fresh_csv_exact', fresh, owner, company)
    checked(inventory(lab.fixture) == lab.bindings, 'native deployment identity changed')
    lab.attempt.update(file_lifetime_seconds=file_seconds, export_lifetime_seconds=60)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    args = parser.parse_args()
    attempt = AttemptLedger('twenty-data-transfer', source_revision=run('git', 'rev-parse', 'HEAD'),
        source_dirty=bool(run('git', 'status', '--porcelain')), command='qualify_twenty_data_transfer',
        directory=ROOT / '.local' / 'twenty-data-transfer' / 'attempts')
    files = ('tools/qualify_twenty_data_transfer.py', 'tools/qualify_twenty_principals.py',
             'tools/qualify_twenty_business_permissions.py', 'tools/twenty_principal_lab.py', 'uv.lock')
    attempt.update(source_sha256={name: sha256((ROOT / name).read_bytes()).hexdigest() for name in files})
    try:
        directory = args.directory.absolute()
        lock = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            flock(lock, LOCK_EX | LOCK_NB)
            qualify(TwentyPrincipalLab(directory, attempt))
        finally:
            os.close(lock)
        attempt.finish('SCOPED_PASS')
    except (Exception, KeyboardInterrupt) as error:
        attempt.finish('FAIL', error_type=type(error).__name__)
        raise
    finally:
        print(f'Owner attempt {attempt.attempt_id}')


if __name__ == '__main__':
    main()
