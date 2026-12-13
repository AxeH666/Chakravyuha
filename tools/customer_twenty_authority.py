"""Review and sign the existing Twenty site activation and exact-request approval offline."""

from contextlib import nullcontext
import json
import os
from tempfile import NamedTemporaryFile
import sys
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from chakravyuh import customer_site_package as site
from chakravyuh.adapters import application_ingress as ingress, credential_response as response, registry, twenty_origin
from chakravyuh.adapters.workload import distinct_keys
from chakravyuh.decision_log import _decode
from chakravyuh.evidence import authentic, canonical, digest, signed
from tools import customer_distribution as distribution
from tools import customer_twenty_enrollment as enrollment, customer_twenty_response as authority


def public(path):
    return Ed25519PublicKey.from_public_bytes(site.read_regular(path, 32))


def prepare_grant(args, directory, current, selection, keys, origin, native_pin, now):
    """Derive the existing exact-key grant from owner enrollment and the selected native transition."""
    selected = enrollment.observe(selection, current, keys['owner'])
    review = _decode(site.read_regular(directory/'successor-review.json', 65536, private=True))
    active = registry.read_current(args.registry, keys['owner'], args.system)
    if (digest(review) != args.registration_review_sha256 or review['schema'] != 'customer-twenty-successor-review-v1'
            or review['registration'] != active['value'] or active['value']['revision'] != 2
            or digest(active) != current['registration_sha256']
            or review['site_id'] != current['site_id'] or review['site_sha256'] != current['site_package_sha256']
            or review['distribution_sha256'] != current['distribution_sha256']
            or review['source']['commit'] != args.expected_source or review['owner_sha256'] != current['owner_sha256']
            or review['prefix'] != current['install_prefix'] or review['registry'] != current['registry_path']):
        raise ValueError('reviewed successor differs from the selected installation')
    if digest(origin) != args.origin_sha256 or authority.key_pin(keys['verifier']) != native_pin:
        raise ValueError('guarded origin or native verifier differs from the trusted handoff')
    guard = _decode(site.read_regular(directory/'guard.json', 65536, private=True))
    twenty_origin.verify_origin(origin, guard, review, digest(active), current['distribution_sha256'])

    binding = ingress.verified_binding(authority.read_envelope(directory/'binding.json'), keys['owner'])
    request = authority.read_envelope(directory/'grant-request.json')
    if (binding['schema'] != 'application-ingress-binding-v1' or not binding['enabled']
            or ingress.revision(binding) != args.binding_revision
            or binding['deployment'] != args.system or set(request) != {
                'credential', 'sibling', 'writer', 'broker_epoch', 'writer_epoch', 'starts_ns', 'expires_ns'}):
        raise ValueError('active owner enrollment and a finite grant request required')
    value = dict(request, schema=response.ELAPSED_SCHEMA, policy=response.POLICY_ID, deployment=args.system,
                 workspace=binding['workspace'], incident=binding['incident'], resource=binding['company'],
                 revision=ingress.revision(binding), origin_sha256=digest(origin))
    response.check_epochs(value)
    response.validate_grant(value, now)
    credentials = {item['native_id']: item for item in binding['credentials'].values()}
    target, sibling = (credentials[request[role]] for role in ('credential', 'sibling'))
    if (target['workload'] == sibling['workload']
            or min(ingress.expiry_ns(item['expires_at']) for item in (target, sibling)) < value['expires_ns']):
        raise ValueError('distinct enrolled workloads must remain valid through grant expiry')
    preview = dict(purpose='owner_credential_grant', action='revoke_registered_credential',
                   site=current['site_id'], selection_sha256=selected['selection_sha256'],
                   registration_review_sha256=digest(review), owner_sha256=current['owner_sha256'],
                   grant_expires_ns=value['expires_ns'], grant=value)
    return preview, value, response.GRANT_DOMAIN, keys['owner']


def prepare(args):
    directory = args.inputs.absolute()
    distribution.private_directory(directory)
    keys = {role: public(directory / (role + '.pub')) for role in ('owner', 'operator', 'verifier')}
    distinct_keys([*keys.values(), public(args.trusted_key)])
    installation = dict(package=args.package, site_package=args.site_package, release_key=args.trusted_key,
                        source=args.expected_source, prefix=args.prefix, registry_path=args.registry,
                        system=args.system, owner=keys['owner'])
    current, pins = enrollment.current_site_trust(**installation, for_response=True)
    native_pin = pins['native_verifier']
    if authority.key_pin(keys['operator']) in pins.values():
        raise ValueError('separate approver authority required')
    selection = authority.read_envelope(args.selection)
    origin = authority.read_envelope(directory/'origin.json')
    now = time.time_ns()
    if not isinstance(origin, dict):
        raise ValueError('signed grant requires a guarded origin')
    if args.operation.startswith('grant-'):
        return prepare_grant(args, directory, current, selection, keys, origin, native_pin, now)
    grant = authority.read_envelope(directory/'grant.json')
    fields = response.read_grant(grant, keys['owner'], now)
    activation = authority.activation_value(selection, current, native_pin, grant, origin, keys)
    preview = {
        'site': current['site_id'], 'system': current['system_id'], 'workspace': fields['workspace'],
        'credential': fields['credential'], 'sibling': fields['sibling'], 'resource': fields['resource'],
        'grant_expires_ns': fields['expires_ns'], 'grant_sha256': digest(grant),
        'owner_sha256': authority.key_pin(keys['owner']), 'activation_value_sha256': digest(activation),
        'operator_sha256': authority.key_pin(keys['operator']), 'verifier_sha256': native_pin,
        'origin_sha256': fields['origin_sha256'], 'action': 'revoke_registered_credential',
    }
    if args.operation.startswith('owner-'):
        preview['purpose'] = 'site_activation'
        return preview, activation, authority.ACTIVATION_DOMAIN, keys['owner']

    keys['witness'] = public(directory/'witness.pub')
    distinct_keys([*keys.values(), public(args.trusted_key)])
    if authority.key_pin(keys['witness']) in pins.values():
        raise ValueError('separate witness authority required')
    envelope = authority.read_envelope(directory/'activation.json')
    if authentic(envelope, keys['owner'], domain=authority.ACTIVATION_DOMAIN) != activation:
        raise ValueError('site activation differs')
    intent = authority.read_envelope(directory/'intent.json')
    if not response.finite_intent(intent) or intent.get('activation_sha256') != digest(envelope):
        raise ValueError('request is outside the reviewed site activation')
    response.context(intent, grant, authority.read_envelope(directory/'event.json'),
                     authority.read_envelope(directory/'preflight.json'), keys, now)
    if type(args.expires_ns) is not int or not now < args.expires_ns <= min(
            fields['expires_ns'], now + response.POLICY['max_approval_seconds'] * 1_000_000_000):
        raise ValueError('approval must expire within the live owner grant and the approval window')
    value = {'request_id': response.request_identity(intent), 'policy': response.POLICY_ID,
             'expires_ns': args.expires_ns}
    preview.update(purpose='exact_request_approval', request_id=value['request_id'],
                   activation_sha256=digest(envelope), witness_sha256=authority.key_pin(keys['witness']),
                   approval_expires_ns=args.expires_ns)
    return preview, value, response.APPROVAL_DOMAIN, keys['operator']


def run(args):
    signing = args.operation.endswith('-sign')
    supplied = (args.signing_key, args.reviewed_sha256, args.output)
    if (signing and not all(supplied)) or (not signing and any(supplied)):
        raise ValueError('signing requires the reviewed digest, role key and new output together')
    grant_operation = args.operation.startswith('grant-')
    for name in ('registration_review_sha256', 'origin_sha256', 'binding_revision'):
        if grant_operation != bool(getattr(args, name, None)):
            raise ValueError('grant issuance requires successor, guarded origin and policy pins')
    if not args.operation.startswith('approver-') and args.expires_ns is not None:
        raise ValueError('approval deadline applies only to the separate request approval')
    guard = registry.lifecycle(args.registry.absolute()) if signing else nullcontext()
    with guard:
        return review_or_sign(args, signing)


def review_or_sign(args, signing):
    preview, value, domain, expected_key = prepare(args)
    result = {'review': preview, 'review_sha256': digest(preview), 'protection': 'UNKNOWN'}
    if signing:
        if args.reviewed_sha256 != result['review_sha256']:
            raise ValueError('reviewed target or authority changed')
        signer = Ed25519PrivateKey.from_private_bytes(site.read_regular(args.signing_key, 32, private=True))
        if signer.public_key().public_bytes_raw() != expected_key.public_bytes_raw():
            raise ValueError('signing role differs from the reviewed authority')
        expires = preview.get('approval_expires_ns', preview['grant_expires_ns'])
        if time.time_ns() >= expires:
            raise ValueError('reviewed authority expired before signing')
        envelope = signed(value, signer, domain=domain)
        distribution.private_directory(args.output.absolute().parent)
        with NamedTemporaryFile(dir=args.output.parent) as temporary:
            temporary.write(canonical(envelope))
            temporary.flush()
            os.fsync(temporary.fileno())
            os.link(temporary.name, args.output)
        result['signed_sha256'] = digest(envelope)
    return result


if __name__ == '__main__':
    import argparse
    from sqlite3 import Error as SQLiteError
    from subprocess import SubprocessError
    from zipfile import BadZipFile
    from chakravyuh.router import RouterFailure

    parser = argparse.ArgumentParser(description=__doc__)
    distribution.authority_arguments(parser)
    try:
        print(json.dumps(run(parser.parse_args()), sort_keys=True))
    except (OSError, KeyError, ValueError, TypeError, AttributeError, InvalidSignature, RecursionError, BadZipFile, SQLiteError, RouterFailure,
            SubprocessError):
        sys.exit('Twenty authority refused. Check the current site, role, signed inputs, scope and expiry.')
