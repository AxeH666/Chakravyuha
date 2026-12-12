"""Qualify stock Twenty browser and API permissions on an owned lab copy."""

import argparse
from contextlib import contextmanager
from fcntl import LOCK_EX, LOCK_NB, flock
from hashlib import sha256
import os
from pathlib import Path
import re
from urllib.parse import urlsplit
from uuid import uuid4

from playwright.sync_api import sync_playwright

from chakravyuh.attempts import AttemptLedger
from tools.application_profiles import private_json
from tools.qualify_docker_observation import ROOT
from tools.qualify_twenty_principals import NativeRefusal, TwentyPrincipalLab, data_record, identifier
from tools.twenty_principal_lab import inventory, run


OBJECTS = 'query {objects(paging:{first:100}){edges{node{id nameSingular fieldsList{id name type}}}}}'
ASSIGN = ('mutation Assign($id:UUID!,$role:UUID!){'
          'updateWorkspaceMemberRole(workspaceMemberId:$id,roleId:$role){id roles{id}}}')
ME = 'query {currentUser{id workspaceMember{id roles{id}}}}'
WORKSPACE = 'query {currentWorkspace{id isPublicInviteLinkEnabled}}'
ONBOARDING = 'query {currentUser{onboardingStatus}}'
READ = 'query Company($id:UUID!){company(filter:{id:{eq:$id}}){id name %s}}'
REVENUE = 'annualRevenue{amountMicros currencyCode}'
UPDATE = ('mutation EditCompany($id:UUID!,$data:CompanyUpdateInput!){'
          'updateCompany(id:$id,data:$data){id name}}')
ROW_GATE = ('mutation Rows($input:UpsertRowLevelPermissionRulesInput!){'
            'upsertRowLevelPermissionRules(input:$input){__typename}}')
DISABLED_ROWS = 'Row level permission predicate feature is disabled'


def checked(condition, reason):
    if not condition:
        raise NativeRefusal(reason)


def assignment(lab, owner, member_id, role_id):
    result = lab.metadata('updateWorkspaceMemberRole', ASSIGN,
                          {'id': member_id, 'role': role_id}, owner)
    checked(result == {'id': member_id, 'roles': [{'id': role_id}]},
            'native role assignment differs')


def check_member(lab, session, enrolled, role_id):
    me = lab.metadata('currentUser', ME, token=session)
    checked(me == {'id': enrolled['user_id'], 'workspaceMember': {
        'id': enrolled['member_id'], 'roles': [{'id': role_id}],
    }}, 'native member identity or active role differs')


def configure_object(lab, owner, role, object_id, editable):
    permission = {'objectMetadataId': object_id, 'canReadObjectRecords': True,
                  'canUpdateObjectRecords': editable, 'canSoftDeleteObjectRecords': False,
                  'canDestroyObjectRecords': False}
    response = lab.metadata('upsertObjectPermissions',
        'mutation Permit($input:UpsertObjectPermissionsInput!){'
        'upsertObjectPermissions(upsertObjectPermissionsInput:$input){'
        + ' '.join(permission) + '}}',
        {'input': {'roleId': role, 'objectPermissions': [permission]}}, owner)
    checked(response == [permission], 'native object permission differs')


def configure_field(lab, owner, role, object_id, field_id):
    permission = {'objectMetadataId': object_id, 'fieldMetadataId': field_id,
                  'canReadFieldValue': False, 'canUpdateFieldValue': False}
    response = lab.metadata('upsertFieldPermissions',
        'mutation Fields($input:UpsertFieldPermissionsInput!){'
        'upsertFieldPermissions(upsertFieldPermissionsInput:$input){'
        + ' '.join(permission) + '}}',
        {'input': {'roleId': role, 'fieldPermissions': [permission]}}, owner)
    checked(response == [permission], 'native field permission differs')


def observe_row_entitlement(lab, owner, role, object_id):
    # The role is fresh and unassigned. An entitled server would save zero rules.
    variables = {'input': {'roleId': role, 'objectMetadataId': object_id, 'rules': []}}
    status, body, _, elapsed = lab.request('POST', '/metadata',
        {'query': ROW_GATE, 'variables': variables}, owner)
    errors = (body or {}).get('errors') or []
    result = data_record(body, 'upsertRowLevelPermissionRules')
    blocked = (status == 200 and result is None and len(errors) == 1
               and errors[0].get('message') == DISABLED_ROWS
               and errors[0].get('extensions', {}).get('code') == 'FORBIDDEN')
    enabled = (status == 200 and errors == []
               and result == {'__typename': 'UpsertRowLevelPermissionRulesResultDTO'})
    lab.step(operation='row_entitlement', http=status, elapsed_ms=elapsed,
             checked=blocked or enabled, status='BLOCKED' if blocked else 'NOT_TESTED',
             native_reason=DISABLED_ROWS if blocked else None)
    checked(blocked or enabled, 'native row entitlement could not be established')
    return 'BLOCKED' if blocked else 'NOT_TESTED'


def observe(lab, surface, case, session, company, marker, *, concealed=False, include=True):
    if surface == 'REST':
        result = lab.request('GET', '/rest/companies/' + company['id'], token=session)
    else:
        result = lab.request('POST', '/graphql', {
            'query': READ % (REVENUE if include else ''), 'variables': {'id': company['id']},
        }, session)
    status, body, raw, elapsed = result
    row = data_record(body, 'company')
    errors = (body or {}).get('errors') or []
    codes = [item.get('extensions', {}).get('code') for item in errors]
    marker_visible = str(marker).encode() in raw
    exact = (isinstance(row, dict) and row.get('id') == company['id']
             and row.get('name') == company['name'])
    missing = isinstance(row, dict) and row.get('annualRevenue') in (None, {})
    graphql_field_denial = (surface == 'GraphQL' and status == 200 and bool(errors)
                            and all(code == 'FORBIDDEN' for code in codes))
    if concealed:
        good = not marker_visible and (status == 200 and not errors and exact and missing
                                       or include and graphql_field_denial
                                       and (row is None or exact and missing))
    else:
        revenue = row.get('annualRevenue') if isinstance(row, dict) else None
        good = (status == 200 and not errors and exact and marker_visible
                and isinstance(revenue, dict) and str(revenue.get('amountMicros')) == str(marker)
                and revenue.get('currencyCode') == 'USD')
    lab.step(operation=case, surface=surface, http=status, elapsed_ms=elapsed,
             exact_record=exact, field_visible=marker_visible, error_count=len(errors), check=good)
    checked(good, f'{surface} {case} expectation failed')


def claim_rest(lab, case, method, path, session, operation, *, payload=None,
               expected=None, forbidden_marker=None):
    status, body, raw, elapsed = lab.request(method, path, payload, session)
    row = data_record(body, operation)
    if expected is None:
        good = (status in (401, 403) and row is None
                and (forbidden_marker is None or forbidden_marker.encode() not in raw))
    else:
        good = status in (200, 201) and isinstance(row, dict) and all(
            row.get(key) == value for key, value in expected.items())
    lab.step(operation=case, surface='REST', method=method, http=status, elapsed_ms=elapsed,
             record_present=isinstance(row, dict), check=good)
    checked(good, f'REST {case} expectation failed')
    return row


def claim_graphql_update(lab, case, session, company, data, *, allowed):
    status, body, _, elapsed = lab.request('POST', '/graphql', {
        'query': UPDATE, 'variables': {'id': company['id'], 'data': data},
    }, session)
    errors = (body or {}).get('errors') or []
    row = data_record(body, 'updateCompany')
    if allowed:
        good = status == 200 and not errors and row == company | {'name': data['name']}
    else:
        good = (status == 200 and row is None and bool(errors)
                and all(error.get('extensions', {}).get('code') == 'FORBIDDEN' for error in errors))
    lab.step(operation=case, surface='GraphQL', http=status, elapsed_ms=elapsed,
             error_count=len(errors), record_present=isinstance(row, dict), check=good)
    checked(good, f'GraphQL {case} expectation failed')


def validate_admin_refusal(lab, owner, member, role_id):
    query = 'query Roles {getRoles {id}}'
    found = lab.metadata('getRoles', query, token=owner)
    checked(any(role['id'] == role_id for role in found), 'administrative positive missing')
    lab.metadata('getRoles', query, token=member, expect_denied=True)


def browser_login(page, origin, account):
    page.goto(origin, wait_until='domcontentloaded')
    page.get_by_placeholder('Email', exact=True).fill(account['email'])
    page.get_by_role('button', name='Continue', exact=True).click()
    page.locator('input[type=password]').fill(account['password'])
    page.get_by_role('button', name='Sign in', exact=True).click()


@contextmanager
def browser_page(browser, origin, *, no_viewport=False, native_assets=False):
    context = browser.new_context(accept_downloads=False, service_workers='block', no_viewport=no_viewport)
    allowed = urlsplit(origin)
    try:
        def route_local(route):
            target = urlsplit(route.request.url)
            if (target.scheme, target.netloc) == (allowed.scheme, allowed.netloc):
                route.continue_()
            else:
                route.abort()
        # Twenty preloads over a thousand same-origin assets. Match other requests in the
        # driver so this burst need not cross the Windows/WSL control pipe in both directions.
        pattern = re.compile(r'^(?!' + re.escape(origin) + r'/assets/)') if native_assets else '**/*'
        context.route(pattern, route_local)
        page = context.new_page()
        page.set_default_timeout(12000)
        yield page
    finally:
        context.close()


def wait_for_onboarding_page(page, *, accept_home=False):
    page.wait_for_url(lambda url: urlsplit(url).path.startswith('/objects/')
        or urlsplit(url).path in ('/create/profile', '/invite-team')
        or (accept_home and urlsplit(url).path == '/home'), wait_until='domcontentloaded')
    return urlsplit(page.url).path


def complete_profile(page, first_name):
    page.get_by_placeholder('Tim', exact=True).fill(first_name)
    page.get_by_placeholder('Apple', exact=True).fill('Synthetic')
    page.get_by_role('button', name='Continue', exact=True).click()


def invites_request(response):
    return (urlsplit(response.url).path == '/metadata' and response.request.method == 'POST'
            and response.request.post_data_json.get('operationName') == 'SendInvitations')


def skip_invites(page):
    page.get_by_text('Skip', exact=True).click()
    with page.expect_response(invites_request) as observed:
        page.get_by_role('dialog').get_by_role('button', name='Skip anyway', exact=True).click()
    response = observed.value
    body = response.json()
    errors = body.get('errors') or []
    return response.status, [error.get('extensions', {}).get('code') for error in errors], body


def browser_owner_workflow(lab, browser, account, owner, company):
    with browser_page(browser, lab.origin) as page:
        browser_login(page, lab.origin, account)
        stage = wait_for_onboarding_page(page)
        if stage == '/create/profile':
            complete_profile(page, 'Workspace Owner')
            page.wait_for_url(lambda url: urlsplit(url).path != '/create/profile',
                              wait_until='domcontentloaded')
            checked(lab.metadata('currentUser', ONBOARDING, token=owner)['onboardingStatus']
                    in ('INVITE_TEAM', 'COMPLETED'), 'unexpected owner onboarding state')
            page.reload(wait_until='domcontentloaded')
            stage = wait_for_onboarding_page(page)
        if stage == '/invite-team':
            status, errors, body = skip_invites(page)
            checked(status == 200 and not errors and data_record(body, 'sendInvitations'),
                    'owner onboarding invite skip failed')
            lab.step(operation='owner_browser_invite_skip', surface='Browser', http=status, check=True)
        link = page.get_by_role('link', name=company['name'], exact=True)
        target = urlsplit(link.get_attribute('href'))
        checked(not target.scheme and not target.netloc
                and target.path == '/object/company/' + company['id'], 'browser target differs')
        link.click()
        page.get_by_role('heading', name=company['name'], exact=True).wait_for()
        lab.step(operation='owner_browser_open_exact_company', surface='Browser', check=True)
        page.get_by_role('button', name='Close side panel', exact=True).click()
        page.get_by_role('button', name='Create Company', exact=True).click()
        page.get_by_role('heading', name='Create Company', exact=True).wait_for()
        name = 'Browser business ' + uuid4().hex[:10]
        page.locator('[contenteditable="true"]:visible').fill(name)

        def creation(response):
            return (urlsplit(response.url).path == '/graphql' and response.request.method == 'POST'
                    and response.request.post_data_json.get('operationName') == 'CreateOneCompany')

        with page.expect_response(creation) as observed:
            page.get_by_role('button', name='Create', exact=False).filter(
                has_text='Ctrl').click()
        response = observed.value
        body = response.json()
        row = data_record(body, 'createCompany')
        checked(response.ok and not body.get('errors') and isinstance(row, dict)
                and row.get('name') == name, 'native browser company creation not observed')
        created = {'id': identifier(row['id']), 'name': name}
        page.get_by_role('link', name=name, exact=True).wait_for()
        lab.step(operation='owner_browser_create_company', surface='Browser', http=response.status,
                 check=True)
        claim_rest(lab, 'browser_create_readback', 'GET', '/rest/companies/' + created['id'],
                   owner, 'company', expected=created)


def browser_member_workflow(lab, browser, account, member, company, marker, *, concealed):
    with browser_page(browser, lab.origin) as page:
        browser_login(page, lab.origin, account)
        stage = wait_for_onboarding_page(page)
        if stage == '/create/profile':
            complete_profile(page, 'Business Member')
            page.wait_for_url(lambda url: urlsplit(url).path != '/create/profile',
                              wait_until='domcontentloaded')
            page.reload(wait_until='domcontentloaded')
            stage = wait_for_onboarding_page(page)
        if stage == '/invite-team':
            status, errors, body = skip_invites(page)
            native = lab.metadata('currentUser', ONBOARDING, token=member)
            blocked = (status == 200 and errors == ['FORBIDDEN']
                       and data_record(body, 'sendInvitations') is None
                       and native == {'onboardingStatus': 'INVITE_TEAM'}
                       and urlsplit(page.url).path == '/invite-team')
            lab.step(operation='member_browser_onboarding', surface='Browser', http=status,
                     status='BLOCKED' if blocked else 'NOT_TESTED', check=blocked)
            checked(blocked, 'member onboarding could not be established')
            return 'BLOCKED'
        link = page.get_by_role('link', name=company['name'], exact=True)
        target = urlsplit(link.get_attribute('href'))
        checked(not target.scheme and not target.netloc
                and target.path == '/object/company/' + company['id'], 'member browser target differs')
        def detail_response(response):
            if urlsplit(response.url).path != '/graphql' or response.request.method != 'POST':
                return False
            operation = response.request.post_data_json
            if not isinstance(operation, dict) or operation.get('operationName') != 'FindOneCompany':
                return False
            row = data_record(response.json(), 'company')
            return isinstance(row, dict) and row.get('id') == company['id']

        with page.expect_response(detail_response) as observed:
            link.click()
        response = observed.value
        page.get_by_role('heading', name=company['name'], exact=True).wait_for()
        body = response.json()
        record = data_record(body, 'company')
        visible = str(marker).encode() in response.body()
        revenue = record.get('annualRevenue')
        correct_value = (isinstance(revenue, dict) and str(revenue.get('amountMicros')) == str(marker)
                         and revenue.get('currencyCode') == 'USD')
        good = (response.status == 200 and not body.get('errors') and record['id'] == company['id']
                and record.get('name') == company['name'] and visible != concealed
                and (revenue in (None, {}) if concealed else correct_value))
        lab.step(operation='member_browser_hidden_field' if concealed else 'member_browser_before',
                 surface='Browser', http=response.status, exact_record=True, field_visible=visible, check=good)
        checked(good, 'member browser field expectation failed')
        return 'PASS'


def qualify(lab, browser):
    accounts = private_json(lab.directory / 'accounts.json')
    enrollment = private_json(lab.directory / 'enrollment.json')
    checked(enrollment['deployment'] == lab.fixture, 'input copy differs from native deployment')
    owner = lab.login(accounts['owner'])['token']
    member = lab.login(accounts['business'])['token']
    enrolled = enrollment['principals']['business']
    previous_role, = enrolled['roles']
    check_member(lab, member, enrolled, previous_role['id'])
    workspace = lab.metadata('currentWorkspace', WORKSPACE, token=owner)
    checked(workspace == {'id': enrollment['workspace_id'], 'isPublicInviteLinkEnabled': False},
            'fixture workspace or invite policy differs')
    metadata = lab.metadata('objects', OBJECTS, token=owner)
    company_object, = [edge['node'] for edge in metadata['edges']
                       if edge['node']['nameSingular'] == 'company']
    object_id = identifier(company_object['id'])
    field, = [field for field in company_object['fieldsList']
              if field['name'] == 'annualRevenue' and field['type'] == 'CURRENCY']
    marker = (100000 + uuid4().int % 900000) * 1000000
    company = {'name': 'Business controls ' + uuid4().hex[:10]}
    seeded = claim_rest(lab, 'seed_company', 'POST', '/rest/companies', member, 'createCompany',
        payload=company | {'annualRevenue': {'amountMicros': marker, 'currencyCode': 'USD'}},
        expected=company)
    company['id'] = identifier(seeded['id'])
    path = '/rest/companies/' + company['id']
    name = {'firstName': 'Control-' + uuid4().hex[:10], 'lastName': 'Synthetic'}
    person = claim_rest(lab, 'seed_person', 'POST', '/rest/people', owner, 'createPerson',
        payload={'name': name}, expected={'name': name})
    person_path = '/rest/people/' + identifier(person['id'])
    role = lab.role(owner, 'Business controls ' + uuid4().hex[:10], user=True)
    configure_object(lab, owner, role, object_id, editable=True)
    configure_field(lab, owner, role, object_id, identifier(field['id']))
    row_status = observe_row_entitlement(lab, owner, role, object_id)
    for surface in ('REST', 'GraphQL'):
        observe(lab, surface, 'member_before', member, company, marker)
    browser_owner_workflow(lab, browser, accounts['owner'], owner, company)
    browser_before = browser_member_workflow(lab, browser, accounts['business'], member, company,
                                             marker, concealed=False)
    try:
        assignment(lab, owner, enrolled['member_id'], role)
        check_member(lab, member, enrolled, role)
        for surface in ('REST', 'GraphQL'):
            observe(lab, surface, 'hidden_field_existing_session', member, company, marker,
                    concealed=True)
        observe(lab, 'GraphQL', 'permitted_selection', member, company, marker,
                concealed=True, include=False)
        browser_member = browser_member_workflow(lab, browser, accounts['business'], member, company,
                                                 marker, concealed=True)
        claim_rest(lab, 'person_owner_read', 'GET', person_path, owner, 'person',
                   expected={'id': person['id'], 'name': name})
        claim_rest(lab, 'person_read_denied', 'GET', person_path, member, 'person',
                   forbidden_marker=name['firstName'])
        validate_admin_refusal(lab, owner, member, role)
        claim_rest(lab, 'hidden_field_write_denied', 'PATCH', path, member, 'updateCompany',
            payload={'annualRevenue': {'amountMicros': marker + 1000000, 'currencyCode': 'USD'}})
        claim_graphql_update(lab, 'hidden_field_write_denied', member, company,
            {'annualRevenue': {'amountMicros': marker + 1000000, 'currencyCode': 'USD'}}, allowed=False)
        observe(lab, 'REST', 'protected_value_unchanged', owner, company, marker)
        company['name'] += ' Updated'
        claim_rest(lab, 'permitted_field_write', 'PATCH', path, member, 'updateCompany',
                   payload={'name': company['name']}, expected=company)
        observe(lab, 'REST', 'allowed_write_persisted', owner, company, marker)
        second_name = company['name'] + ' GraphQL'
        claim_graphql_update(lab, 'permitted_field_write', member, company,
                             {'name': second_name}, allowed=True)
        company['name'] = second_name
        observe(lab, 'REST', 'graphql_write_persisted', owner, company, marker)
        configure_object(lab, owner, role, object_id, editable=False)
        claim_rest(lab, 'company_write_denied', 'PATCH', path, member, 'updateCompany',
                   payload={'name': company['name'] + ' Unauthorized'})
        claim_graphql_update(lab, 'company_write_denied', member, company,
                             {'name': company['name'] + ' Unauthorized'}, allowed=False)
        observe(lab, 'REST', 'protected_name_unchanged', owner, company, marker)
    finally:
        assignment(lab, owner, enrolled['member_id'], previous_role['id'])
    check_member(lab, member, enrolled, previous_role['id'])
    for surface in ('REST', 'GraphQL'):
        observe(lab, surface, 'restored_member', member, company, marker)
    checked(lab.metadata('currentWorkspace', WORKSPACE, token=owner) == workspace,
            'invite policy or workspace changed')
    checked(inventory(lab.fixture) == lab.bindings, 'native deployment identity changed')
    return row_status, {'baseline': browser_before, 'restricted': browser_member}


def finish_member_qualification(attempt, member_browser):
    if member_browser != {'baseline': 'PASS', 'restricted': 'PASS'}:
        attempt.finish('BLOCKED')
        raise SystemExit('Scoped qualification requires both native Member browser results')
    attempt.finish('SCOPED_PASS')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    args = parser.parse_args()
    attempt = AttemptLedger('twenty-business-permissions', source_revision=run('git', 'rev-parse', 'HEAD'),
        source_dirty=bool(run('git', 'status', '--porcelain')), command='qualify_twenty_business_permissions',
        directory=ROOT / '.local' / 'twenty-business-depth' / 'attempts')
    files = ('tools/qualify_twenty_business_permissions.py', 'tools/qualify_twenty_principals.py',
             'tools/twenty_principal_lab.py', 'tools/application_profiles.py', 'uv.lock')
    attempt.update(source_sha256={name: sha256((ROOT / name).read_bytes()).hexdigest() for name in files})
    try:
        os.environ.setdefault('PLAYWRIGHT_BROWSERS_PATH', str(ROOT / '.local' / 'playwright-browsers'))
        directory = args.directory.absolute()
        lock = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            flock(lock, LOCK_EX | LOCK_NB)
            with sync_playwright() as playwright, playwright.chromium.launch() as browser:
                rows, member_browser = qualify(TwentyPrincipalLab(directory, attempt), browser)
                attempt.update(row_level_permissions=rows, member_browser=member_browser,
                               browser_version=browser.version)
        finally:
            os.close(lock)
        finish_member_qualification(attempt, member_browser)
    except (Exception, KeyboardInterrupt) as error:
        attempt.finish('FAIL', error_type=type(error).__name__)
        raise
    finally:
        print(f'Owner attempt {attempt.attempt_id}')


if __name__ == '__main__':
    main()
