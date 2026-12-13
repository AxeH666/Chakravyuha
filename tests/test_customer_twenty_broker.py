"""Session-level signed authority and restart controls, using an inert writer transport."""

from argparse import Namespace
from datetime import datetime, timezone
import json
import time
from uuid import uuid4
from unittest import TestCase
from unittest.mock import Mock, patch

from chakravyuh.adapters import application_ingress as ingress, credential_response as response
from chakravyuh.evidence import canonical, digest, signed
from chakravyuh import backup_store, runtime
from chakravyuh.response_broker import BrokerDenied
from tools import customer_distribution as dist
from tools import customer_twenty_broker as service
from tools import customer_twenty_enrollment as enrollment, customer_twenty_response as site
from tests import test_customer_twenty_enrollment as registered, test_credential_response as credential


class CustomerBrokerTests(TestCase):
    def setUp(self):
        lab = registered.TwentyEnrollmentTests()
        lab.setUp()
        self.addCleanup(lab.doCleanups)
        self.installation_fixture = lab
        case = credential.CredentialResponseTests()
        case.setUp()
        self.addCleanup(case.doCleanups)
        self.case = case
        self.root = lab.root
        self.inputs = self.root/'inputs'
        self.inputs.mkdir(mode=0o700)
        self.keys = case.keys | {'owner': lab.owner}
        pins = lab.site['trust_pins'] | {'native_verifier': site.key_pin(self.keys['verifier'].public_key())}
        site_path = self.root/'selected.zip'
        lab.make_site(site_path, lab.site | {'trust_pins': pins})
        current = lab.binding(site_package=site_path)
        self.origin = {'schema': 'twenty-guarded-response-origin-v1',
                       'registration_sha256': current['registration_sha256'],
                       'roles': {'writer': {'release_sha256': current['distribution_sha256']}}}
        self.selection = signed(current, lab.owner, domain=enrollment.DOMAIN)
        selection_path = self.root/'selection.json'
        dist.write(selection_path, canonical(self.selection))
        self.current = current
        for name, key in self.keys.items():
            if name == 'broker':
                dist.write(self.inputs/'broker.key', key.private_bytes_raw())
            else:
                dist.write(self.inputs/(name + '.pub'), key.public_key().public_bytes_raw())
        self.args = Namespace(package=lab.args['package'], trusted_key=lab.args['release_key'],
                              expected_source=lab.source['commit'], prefix=lab.args['prefix'],
                              site_package=site_path, registry=lab.args['registry_path'],
                              system=lab.system, selection=selection_path, inputs=self.inputs)
        self.transport_class = service.WriterTransport
        self.transport = self.enterContext(patch.object(service, 'WriterTransport')).return_value
        self.session = service.BrokerSession(self.args)
        self.addCleanup(self.session.close)
        self.public = self.session.keys
        self.grant = signed(case.grant | {'schema': response.ELAPSED_SCHEMA,
                            'deployment': self.args.system, 'origin_sha256': digest(self.origin),
                            'broker_epoch': 'b'*32, 'writer_epoch': 'c'*32},
                            lab.owner, domain=response.GRANT_DOMAIN)
        value = site.activation_value(self.selection, current, pins['native_verifier'], self.grant,
                                      self.origin, self.public)
        self.activation = signed(value, lab.owner, domain=site.ACTIVATION_DOMAIN)
        for name, env in [('origin', self.origin), ('grant', self.grant), ('activation', self.activation)]:
            dist.write(self.inputs/(name + '.json'), canonical(env))

    def test_owner_grant_requires_reviewed_successor_and_enabled_signed_enrollment(self):
        from tools import customer_twenty_authority as issuer
        from chakravyuh.adapters import registry, twenty_origin
        from tests import test_customer_twenty_registration as native

        def put(name, data):
            path = self.inputs/name
            path.write_bytes(canonical(data))
            path.chmod(0o600)
            return path

        owner = self.keys['owner']
        control = registry.Registry(self.args.registry, owner.public_key())
        fixture = native.OwnerRegistrationTests()
        fixture.setUp()
        value = native.registration.native_registration(fixture.engine, fixture.inventory, fixture.system)
        successor = value | dict(revision=2, system_id=self.args.system,
                                 scope=value['scope'] | {'deployment_id': self.args.system})
        control.retire(self.args.system, 1)
        envelope = registry.signed(successor, owner)
        control.enroll(envelope)
        selection = self.current | {'registration_sha256': digest(envelope)}
        self.args.selection.write_bytes(canonical(signed(selection, owner, domain=enrollment.DOMAIN)))
        peers = {name: f'{n:064x}' for n, name in enumerate(twenty_origin.RESPONSE_ROLES, 100)}
        review = dict(schema='customer-twenty-successor-review-v1', registration=successor, origin_peers=peers,
                      source={'commit': self.args.expected_source}, owner_sha256=selection['owner_sha256'],
                      site_id=selection['site_id'], site_sha256=selection['site_package_sha256'],
                      distribution_sha256=selection['distribution_sha256'], prefix=selection['install_prefix'],
                      registry=selection['registry_path'])
        nets = fixture.inventory['networks']
        services = {row['id']: dict(id=row['native_id'], binding_sha256=row['binding_sha256'])
                    for row in successor['components'] if row['kind']=='workload'}
        endpoints = {role: {net: dict(address=f'10.{n}.0.{k}', endpoint=f'{1000+k*10+n:064x}')
                            for n, net in enumerate(attachments, 1)}
                     for k, (role, attachments) in enumerate(native.registration.NETWORKS.items(), 2)}
        review['native_endpoints'] = endpoints
        put('successor-review.json', review)
        addresses = {role: {net: e['address'] for net,e in links.items()} for role,links in endpoints.items()}
        server = addresses['server']['origin']
        roles = {role: dict(id=peers[role], endpoint=f'{2000+k:064x}', address=f'10.1.0.{100+k}',
                            image=(twenty_origin.ENVOY if role == 'edge' else twenty_origin.EVIDENCE).split('@')[1],
                            started_at='2026-12-10T00:00:00+00:00',
                            networks=sorted([nets['origin']] + [f'{200+k*5+n:064x}' for n in
                                            range({'edge':2, 'writer':1}.get(role,0))]))
                 for k,role in enumerate(twenty_origin.RESPONSE_ROLES)}
        roles['writer']['release_sha256'] = selection['distribution_sha256']
        rules = twenty_origin.expected('eth0', server, [roles[r]['address'] for r in twenty_origin.RESPONSE_ROLES])
        guard = dict(namespace='net:[1234]', interface='eth0', snapshot={'nftables': rules})
        put('guard.json', guard)
        origin = dict(schema='twenty-guarded-response-origin-v1', registration_sha256=digest(envelope), roles=roles,
                      server_ip=server, network=nets['origin'], guard_sha256=digest(guard),
                      application=dict(networks=nets, services=services, addresses=addresses))
        put('origin.json', origin)
        workloads = [uuid4().hex for _ in range(2)]
        credentials = [str(uuid4()) for _ in range(2)]
        expiry = datetime.fromtimestamp(time.time()+3600, timezone.utc).isoformat()
        binding = dict(schema='application-ingress-binding-v1', deployment=self.args.system,
                       workspace=str(uuid4()), incident=uuid4().hex, company=str(uuid4()), enabled=True,
                       peer_certificates={f'{n:064x}': workload for n, workload in enumerate(workloads)},
                       credentials={f'{n:064x}': dict(native_id=credential, workload=workload, expires_at=expiry)
                                    for n, (workload, credential) in enumerate(zip(workloads, credentials))})
        put('binding.json', signed(binding, owner, domain=ingress.BINDING_DOMAIN))
        now = time.time_ns()
        request = dict(credential=credentials[0], sibling=credentials[1], writer=uuid4().hex,
                       broker_epoch=uuid4().hex, writer_epoch=uuid4().hex, starts_ns=now, expires_ns=now+60_000_000_000)
        put('grant-request.json', request)
        args = Namespace(**vars(self.args), operation='grant-preview', expires_ns=None,
                         reviewed_sha256=None, signing_key=None, output=None,
                         registration_review_sha256=digest(review), origin_sha256=digest(origin),
                         binding_revision=ingress.revision(binding))
        preview = issuer.run(args)
        args.operation, args.reviewed_sha256 = 'grant-sign', preview['review_sha256']
        args.signing_key, args.output = self.inputs/'issuer.key', self.inputs/'issued.json'
        dist.write(args.signing_key, owner.private_bytes_raw())
        for changes in ({'sibling': credentials[0]}, {'credential': str(uuid4())},
                        {'writer_epoch': request['broker_epoch']}, {'expires_ns': now+601_000_000_000},
                        {'writer': uuid4().hex}):
            with self.subTest(changes=changes):
                put('grant-request.json', request | changes)
                with self.assertRaises((ValueError, KeyError)):
                    issuer.run(args)
                self.assertFalse(args.output.exists())
        put('grant-request.json', request)
        for field in ('registration_review_sha256', 'origin_sha256', 'binding_revision'):
            with patch.object(args, field, '0'*64), self.assertRaises(ValueError):
                issuer.run(args)
        for bad in (dict(origin, application={}), {k:v for k,v in origin.items() if k!='guard_sha256'}):
            put('origin.json', bad)
            with patch.object(args, 'origin_sha256', digest(bad)), self.assertRaises(ValueError):
                issuer.run(args)
        removed_rule = dict(guard, snapshot={'nftables': rules[:-1]})
        changed = dict(origin, guard_sha256=digest(removed_rule))
        put('guard.json', removed_rule)
        put('origin.json', changed)
        with patch.object(args, 'origin_sha256', digest(changed)), self.assertRaisesRegex(ValueError, 'guard rules'):
            issuer.run(args)
        put('guard.json', guard)
        put('origin.json', origin)
        receipt = issuer.run(args)
        grant = json.loads(args.output.read_bytes())
        self.assertEqual(receipt['signed_sha256'], digest(grant))
        self.assertEqual(response.read_grant(grant, owner.public_key(), now), preview['review']['grant'])
        self.assertEqual(grant['value']['resource'], binding['company'])
        self.assertEqual(grant['value']['workspace'], binding['workspace'])
        with self.assertRaises(FileExistsError):
            issuer.run(args)
        control.retire(self.args.system, 2)
        with self.assertRaisesRegex(ValueError, 'inactive'):
            issuer.run(args)

    def test_explicit_session_activation_and_persistent_journal(self):
        with self.assertRaises(BrokerDenied):
            self.session.handle({'operation': 'propose'})
        with self.assertRaises(BrokerDenied):
            self.session.handle({'operation': 'open', 'activation_sha256': 'a'*64})
        result = self.session.handle({'operation': 'open', 'activation_sha256': digest(self.activation)})
        self.assertEqual(result['current_protection'], 'UNKNOWN')
        self.assertTrue((self.args.prefix/'.local/twenty-broker/broker.sqlite').is_file())
        self.transport.dispatch.assert_not_called()
        with self.assertRaises(BrokerDenied):
            self.session.handle({'operation': 'execute', 'request_id': 'b'*64, 'target': 'other'})
        with self.assertRaises(BrokerDenied):
            self.session.handle({'operation': 'execute', 'request_id': 'b'*64})
        self.transport.dispatch.assert_not_called()

    def test_separate_approval_and_retirement_before_dispatch(self):
        self.session.handle({'operation': 'open', 'activation_sha256': digest(self.activation)})
        self.session.broker.now_ns = lambda: self.case.now
        original = self.case.event['value']
        event = signed(original | {'decision': original['decision'] | {'deployment': self.args.system}},
                       self.keys['witness'], domain=ingress.DECISION_DOMAIN)
        preflight = signed(self.case.preflight['value'] | {'event_id': digest(event), 'grant_id': digest(self.grant),
                           'origin_sha256': digest(self.origin)}, self.keys['verifier'], domain=response.PREFLIGHT_DOMAIN)
        dist.write(self.inputs/'event.json', canonical(event))
        dist.write(self.inputs/'preflight.json', canonical(preflight))
        proposed = self.session.handle({'operation': 'propose'})
        request_id = proposed['request']['request_id']

        def command(op):
            return self.session.handle({'operation': op, 'request_id': request_id})

        self.assertEqual(command('execute')['state'], 'awaiting_approval')
        for operation in ('native-receipt', 'export'):
            with self.assertRaises(BrokerDenied):
                command(operation)
        approval = {'request_id': request_id, 'policy': response.POLICY_ID, 'expires_ns': self.case.now+5_000_000_000}
        dest = self.inputs/'approval.json'
        dist.write(dest, canonical(signed(approval, self.keys['owner'], domain=response.APPROVAL_DOMAIN)))
        with self.assertRaises(BrokerDenied):
            command('approve')
        dest.write_bytes(canonical(signed(approval, self.keys['operator'], domain=response.APPROVAL_DOMAIN)))
        self.assertEqual(command('approve')['state'], 'approved')
        (self.inputs/'activation.json').unlink()
        self.assertEqual(command('execute')['state'], 'stale')
        self.transport.dispatch.assert_not_called()

    def test_explicit_installed_journal_scope_refuses_parent_traversal(self):
        with self.assertRaises(runtime.RuntimeFailure):
            backup_store.private(self.args.prefix/'.local'/'..'/'other', root=self.args.prefix)

    def test_failure_to_persist_ticket_precedes_network_and_records_no_send(self):
        transport = object.__new__(self.transport_class)
        transport.journal = self.root
        transport.call = Mock()
        with patch.object(backup_store, 'write', side_effect=OSError('disk full')):
            with self.assertRaises(response.DispatchNotSent):
                transport.dispatch({'value': {'request_id': 'a'*64}})
        transport.call.assert_not_called()
        self.case.approve()
        self.case.transport.dispatch.side_effect = response.DispatchNotSent()
        result = self.case.broker.execute(self.case.identity)
        self.assertEqual((result['state'], result['result']), ('stale', {'dispatched': False}))
        self.assertEqual(self.case.broker.execute(self.case.identity), result)
        self.case.transport.dispatch.assert_called_once()

    def test_epoch_and_legacy_or_changed_writer_refused(self):
        self.transport.call.return_value = {'writer_epoch': '0'*32}
        epoch = self.session.handle({'operation': 'epoch'})
        self.assertEqual(epoch['writer_epoch'], '0'*32)
        self.assertNotEqual(epoch['broker_epoch'], epoch['writer_epoch'])
        self.transport.call.return_value = {'writer_epoch': 3}
        with self.assertRaises(BrokerDenied):
            self.session.handle({'operation': 'epoch'})
        self.origin['roles']['writer']['release_sha256'] = 'f'*64
        (self.inputs/'origin.json').write_bytes(canonical(self.origin))
        with self.assertRaisesRegex(BrokerDenied, 'writer release'):
            self.session.handle({'operation': 'open', 'activation_sha256': digest(self.activation)})
        self.transport.dispatch.assert_not_called()
