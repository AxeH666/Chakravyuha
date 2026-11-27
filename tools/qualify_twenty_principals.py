"""Set up native Twenty principals and verify their authority on an owned lab."""

import argparse
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from pathlib import Path
import re
import secrets
from uuid import UUID, uuid4

from tools.application_profiles import application_request, private_json, save_private
from tools.qualify_docker_observation import ROOT, write
from tools.twenty_principal_lab import attempt_for, inventory

ACCESS_FIELDS = 'token expiresAt'
SESSION_FIELDS = 'tokens{accessOrWorkspaceAgnosticToken{' + ACCESS_FIELDS + '}}'
KEY_QUERY = 'query Key($id:UUID!){apiKey(input:{id:$id}){id revokedAt expiresAt role{id}}}'
CREATE_KEY = ('mutation Create($input:CreateApiKeyInput!){createApiKey(input:$input)'
              '{id expiresAt revokedAt role{id}}}')
JSON_HEADERS = {'Content-Type': 'application/json'}


class NativeRefusal(RuntimeError):
    pass


def identifier(value):
    if str(UUID(value)) != value:
        raise ValueError('canonical native identifier required')
    return value


def data_record(response, operation):
    return ((response or {}).get('data') or {}).get(operation)


def exact_record(response, operation, identity, name):
    row = data_record(response, operation)
    return isinstance(row, dict) and row.get('id') == identity and row.get('name') == name


class TwentyPrincipalLab:
    enrollment_filename = 'enrollment.json'
    enrollment_schema = 'twenty-lab-enrollment-v1'

    def __init__(self, directory, attempt):
        self.directory = directory
        self.fixture = private_json(directory / 'deployment.json')
        self.bindings = self.native_bindings()
        self.origin = self.fixture['origin']
        self.attempt = attempt
        self.checks = []
        self.attempt.update(fixture=self.fixture, native_bindings=self.bindings, checks=[])

    def native_bindings(self):
        return inventory(self.fixture)

    def step(self, **observation):
        self.checks.append(observation)
        self.attempt.update(checks=self.checks)

    def request(self, method, path, payload=None, token=None):
        headers = JSON_HEADERS.copy()
        if token is not None:
            headers['Authorization'] = 'Bearer ' + token
        return application_request(self.origin, method, path, payload, headers, timeout=10)

    def metadata(self, name, query, variables=None, token=None, expect_denied=False):
        status, body, _, elapsed = self.request('POST', '/metadata',
            {'query': query, 'variables': variables or {}}, token)
        errors = (body or {}).get('errors') or []
        codes = [e.get('extensions', {}).get('code', '') for e in errors]
        codes = [code if isinstance(code, str) and re.fullmatch('[A-Z_]{1,45}', code)
                 else 'OTHER' for code in codes]
        self.step(operation=name, http=status, errors=codes, elapsed_ms=elapsed)
        if expect_denied:
            if (status in (401, 403) or (status == 200 and errors and
                all(code in {'FORBIDDEN', 'UNAUTHENTICATED', 'UNAUTHORIZED'} for code in codes))
            ) and data_record(body, name) is None:
                return None
            raise NativeRefusal(f'{name} authorization denial unverified')
        if status != 200 or errors or data_record(body, name) is None:
            raise NativeRefusal(f'{name} failed')
        return data_record(body, name)

    def exchange(self, login):
        return self.metadata(
            'getAuthTokensFromLoginToken',
            'mutation Exchange($token:String!,$origin:String!){'
            'getAuthTokensFromLoginToken(loginToken:$token,origin:$origin){' + SESSION_FIELDS + '}}',
            {'token': login, 'origin': self.origin},
        )['tokens']['accessOrWorkspaceAgnosticToken']

    def login(self, account):
        token = self.metadata('getLoginTokenFromCredentials',
            'mutation Login($email:String!,$password:String!,$site:String!){'
            'getLoginTokenFromCredentials(email:$email,password:$password,origin:$site)'
            '{loginToken{token expiresAt}}}', account | {'site': self.origin})
        return self.exchange(token['loginToken']['token'])

    def new_owner(self, account):
        signup = self.metadata('signUp',
            'mutation Owner($email:String!,$password:String!){signUp(email:$email,password:$password){'
            + SESSION_FIELDS + '}}', account)
        workspace = self.metadata('signUpInNewWorkspace',
            'mutation {signUpInNewWorkspace(input:{displayName:"Twenty system protection lab"})'
            '{loginToken{token} workspace{id}}}',
            token=signup['tokens']['accessOrWorkspaceAgnosticToken']['token'])
        owner = self.exchange(workspace['loginToken']['token'])
        wid = identifier(workspace['workspace']['id'])
        active = self.metadata('activateWorkspace',
            'mutation {activateWorkspace(data:{}){id activationStatus}}', token=owner['token'])
        if active != {'id': wid, 'activationStatus': 'ACTIVE'}:
            raise NativeRefusal('workspace activation unverified')
        return wid, owner

    def role(self, owner, label, *, user=False, api_key=False):
        values = {'label': label, 'canBeAssignedToUsers': user,
                  'canBeAssignedToApiKeys': api_key, 'canBeAssignedToAgents': False}
        values.update(dict.fromkeys((
            'canUpdateAllSettings', 'canAccessAllTools', 'canAccessAllAgentChatChannels',
            'canReadAllObjectRecords', 'canUpdateAllObjectRecords',
            'canSoftDeleteAllObjectRecords', 'canDestroyAllObjectRecords',
        ), False))
        field_list = ' '.join(values)
        role = self.metadata('createOneRole',
            'mutation Role($input:CreateRoleInput!){createOneRole(createRoleInput:$input){id '
            + field_list + '}}', {'input': values}, owner)
        if any(role[key] != value for key, value in values.items()):
            raise NativeRefusal('role defaults differ from requested scope')
        return identifier(role['id'])

    def permit_company_reads(self, owner, role):
        objects = self.metadata('objects',
            'query {objects(paging:{first:100}){edges{node{id nameSingular}}}}', token=owner)
        candidates = [row['node']['id'] for row in objects['edges']
                      if row['node']['nameSingular'] == 'company']
        if len(candidates) != 1:
            raise NativeRefusal('unique native company object required')
        permission = {'objectMetadataId': identifier(candidates[0]), 'canReadObjectRecords': True,
                      'canUpdateObjectRecords': False, 'canSoftDeleteObjectRecords': False,
                      'canDestroyObjectRecords': False}
        observed = self.metadata('upsertObjectPermissions',
            'mutation Permit($input:UpsertObjectPermissionsInput!){'
            'upsertObjectPermissions(upsertObjectPermissionsInput:$input){'
            + ' '.join(permission) + '}}',
            {'input': {'roleId': role, 'objectPermissions': [permission]}}, owner)
        if observed != [permission]:
            raise NativeRefusal('native permission differs from requested scope')

    def member(self, credentials, wid, owner, role=None):
        workspace = self.metadata('currentWorkspace',
            'query {currentWorkspace{id inviteHash isPublicInviteLinkEnabled}}', token=owner)
        if workspace['id'] != wid or not workspace['isPublicInviteLinkEnabled']                 or not workspace['inviteHash']:
            raise NativeRefusal('the isolated fixture lacks a native signup invitation')
        signup = self.metadata('signUpInWorkspace',
            'mutation Member($email:String!,$password:String!,$workspace:UUID!,$invite:String!){'
            'signUpInWorkspace(email:$email,password:$password,workspaceId:$workspace,'
            'workspaceInviteHash:$invite){loginToken{token} workspace{id}}}',
            credentials | {'workspace': wid, 'invite': workspace['inviteHash']})
        if signup['workspace']['id'] != wid:
            raise NativeRefusal('unexpected signup workspace')
        token = self.exchange(signup['loginToken']['token'])
        me = self.metadata('currentUser',
            'query {currentUser{id workspaceMember{id roles{id label}}}}', token=token['token'])
        member = me['workspaceMember']
        if role is not None:
            assigned = self.metadata('updateWorkspaceMemberRole',
                'mutation Assign($id:UUID!,$role:UUID!){'
                'updateWorkspaceMemberRole(workspaceMemberId:$id,roleId:$role){id roles{id label}}}',
                {'id': identifier(member['id']), 'role': role}, owner)
            if assigned['id'] != member['id'] or [r['id'] for r in assigned['roles']] != [role]:
                raise NativeRefusal('native member role assignment unverified')
            member = assigned
        if not member['roles'] or any(r['label'] == 'Admin' for r in member['roles']):
            raise NativeRefusal('non-admin fixture member required')
        return {'user_id': identifier(me['id']), 'member_id': identifier(member['id']),
                'roles': member['roles'], 'session': token}

    def key(self, owner, role, label):
        expiry = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat(timespec='seconds')
        key = self.metadata('createApiKey',
            CREATE_KEY,
            {'input': {'name': label, 'expiresAt': expiry, 'roleId': role}}, owner)
        identity = identifier(key['id'])
        if key['role'] != {'id': role} or key['revokedAt'] is not None:
            raise NativeRefusal('native key role or initial state differs')
        minted = self.metadata('generateApiKeyToken',
            'mutation Mint($id:UUID!,$expires:String!){'
            'generateApiKeyToken(apiKeyId:$id,expiresAt:$expires){token}}',
            {'id': identity, 'expires': key['expiresAt']}, owner)
        if not minted['token']:
            raise NativeRefusal('native credential issuance failed')
        return key | {'token': minted['token']}

    def rest(self, method, path, token, payload=None):
        status, body, raw, elapsed = self.request(method, path, payload, token)
        self.step(operation=method, route=path, http=status, elapsed_ms=elapsed, bytes=len(raw))
        return status, body

    def company_workflow(self, token):
        name = 'System coverage ' + uuid4().hex[:12]
        status, body = self.rest('POST', '/rest/companies', token, {'name': name})
        company = data_record(body, 'createCompany')
        if status not in (200, 201) or not company or company.get('name') != name:
            raise NativeRefusal('company creation unverified')
        identity = identifier(company['id'])
        path = '/rest/companies/' + identity
        status, body = self.rest('GET', path, token)
        if status != 200 or not exact_record(body, 'company', identity, name):
            raise NativeRefusal('company read unverified')
        name += ' Updated'
        status, _ = self.rest('PATCH', path, token, {'name': name})
        if status != 200:
            raise NativeRefusal('company update unverified')
        status, body = self.rest('GET', path, token)
        if status != 200 or not exact_record(body, 'company', identity, name):
            raise NativeRefusal('persisted company update unverified')
        return {'id': identity, 'name': name}

    def verify_key(self, owner, key, company, other_record):
        path = '/rest/companies/' + company['id']
        status, body = self.rest('GET', path, key['token'])
        if status != 200 or not exact_record(body, 'company', company['id'], company['name']):
            raise NativeRefusal('key did not read the enrolled company')
        status, body = self.rest('PATCH', path, key['token'], {'name': 'Forbidden update'})
        if status not in (401, 403) or data_record(body, 'updateCompany') is not None:
            raise NativeRefusal('restricted working key could update the company')
        status, body = self.rest('GET', path, owner)
        if status != 200 or not exact_record(body, 'company', company['id'], company['name']):
            raise NativeRefusal('company changed or owner control failed')
        self.metadata('apiKey', KEY_QUERY, {'id': key['id']}, key['token'], expect_denied=True)
        status, body = self.rest('GET', '/rest/people/' + other_record, key['token'])
        if status not in (401, 403) or data_record(body, 'person') is not None:
            raise NativeRefusal('the restricted key could read a different object')


def qualify(lab, *, routing_member=False):
    identities = ('owner', 'business', 'writer', 'route') if routing_member else ('owner', 'business', 'writer')
    accounts = {kind: {'email': f'{kind}@chakra.invalid', 'password': secrets.token_urlsafe(24)}
                for kind in identities}
    write(lab.directory / 'accounts.json', accounts)
    wid, owner = lab.new_owner(accounts['owner'])
    token = owner['token']
    roles = {'integration': lab.role(token, 'Company read integration', api_key=True),
             'writer': lab.role(token, 'Scoped credential operator', user=True)}
    lab.permit_company_reads(token, roles['integration'])
    flags = lab.metadata('upsertPermissionFlags',
        'mutation Flags($input:UpsertPermissionFlagsInput!){'
        'upsertPermissionFlags(upsertPermissionFlagsInput:$input){id flag roleId}}',
        {'input': {'roleId': roles['writer'], 'permissionFlagKeys': ['API_KEYS_AND_WEBHOOKS']}},
        token)
    if [(entry['flag'], entry['roleId']) for entry in flags] != [
        ('API_KEYS_AND_WEBHOOKS', roles['writer']),
    ]:
        raise NativeRefusal('unexpected credential operator permissions')
    principals = {'business': lab.member(accounts['business'], wid, token),
                  'writer': lab.member(accounts['writer'], wid, token, roles['writer'])}
    if routing_member:
        principals['route'] = lab.member(accounts['route'], wid, token)
    closed = lab.metadata('updateWorkspace',
        'mutation {updateWorkspace(data:{isPublicInviteLinkEnabled:false})'
        '{id isPublicInviteLinkEnabled}}', token=token)
    if closed != {'id': wid, 'isPublicInviteLinkEnabled': False}:
        raise NativeRefusal('native fixture invite closure unverified')
    keys = {kind: lab.key(token, roles['integration'], kind + ' company reader')
            for kind in ('target', 'sibling')}
    if len({key['id'] for key in keys.values()}) != 2:
        raise NativeRefusal('distinct native integration keys required')
    workflows = [lab.company_workflow(principals['business']['session']['token'])
                 for _ in range(5)]
    enrolled = workflows[0]
    first_name = 'Isolation-' + uuid4().hex[:12]
    person_name = {'firstName': first_name, 'lastName': 'Synthetic'}
    status, body = lab.rest('POST', '/rest/people', token, {'name': person_name})
    person = data_record(body, 'createPerson')
    if status not in (200, 201) or not person or person.get('name') != person_name:
        raise NativeRefusal('distinct object control unavailable')
    person_id = identifier(person['id'])
    status, body = lab.rest('GET', '/rest/people/' + person_id, token)
    person = data_record(body, 'person')
    if (status != 200 or not person or person.get('id') != person_id
            or person.get('name') != person_name):
        raise NativeRefusal('distinct object control readback failed')
    writer = principals['writer']['session']['token']
    for key in keys.values():
        lab.verify_key(token, key, enrolled, person_id)
        if lab.metadata('apiKey', KEY_QUERY, {'id': key['id']}, writer) != {
            name: value for name, value in key.items() if name != 'token'
        }:
            raise NativeRefusal('credential management readback mismatch')
    status, body = lab.rest('GET', '/rest/companies/' + enrolled['id'], writer)
    if status not in (401, 403) or data_record(body, 'company') is not None:
        raise NativeRefusal('credential operator inherited CRM data access')
    expiry = (datetime.now(timezone.utc) + timedelta(minutes=15)).isoformat(timespec='seconds')
    lab.metadata('createApiKey', CREATE_KEY,
                 {'input': {'name': 'Refusal control only', 'expiresAt': expiry,
                            'roleId': roles['integration']}},
                 writer, expect_denied=True)
    if lab.native_bindings() != lab.bindings:
        raise NativeRefusal('native identity changed during qualification')
    enrollment_path = lab.directory / lab.enrollment_filename
    save_private(enrollment_path, {
        'schema': lab.enrollment_schema, 'deployment': lab.fixture, 'workspace_id': wid,
        'native_bindings': lab.bindings, 'roles': roles, 'keys': keys, 'company': enrolled,
        'principals': principals, 'owner_session': owner,
    })
    lab.attempt.update(workflows=workflows, checks=lab.checks, verified_keys=len(keys),
                       enrollment_sha256=sha256(enrollment_path.read_bytes()).hexdigest())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    args = parser.parse_args()
    attempt = attempt_for('qualify_principals', ROOT / '.local' / 'twenty-principals' / 'attempts')
    try:
        qualify(TwentyPrincipalLab(args.directory.absolute(), attempt))
        attempt.finish('PASS')
    except Exception as error:
        attempt.finish('FAIL', error_type=type(error).__name__)
        raise
    finally:
        print(f'Owner attempt {attempt.attempt_id}')


if __name__ == '__main__':
    main()
