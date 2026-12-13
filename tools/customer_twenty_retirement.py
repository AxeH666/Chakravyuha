"""Retire only the signed registration selected by the installation owner."""
from contextlib import closing, nullcontext
import json
import sqlite3

from chakravyuh import customer_site_package
from chakravyuh.adapters import registry
from chakravyuh.decision_log import _decode, _private
from chakravyuh.evidence import authentic, digest, signed
from tools import customer_twenty_enrollment as enrollment

DOMAIN = b'CHAKRAVYUH-TWENTY-REGISTRATION-RETIREMENT-v1\0'


def retirement_review(selection, selected, registration):
    return dict(action='retire_selected_registration', selection=selected, selection_sha256=digest(selection),
                revision=registration['revision'], registered_claims=len(registry.Registry.native_keys(registration)))


def retirement_value(review):
    return dict(review=review, reviewed_sha256=digest(review), state='RETIRED',
                active_native_claims=0, protection='UNKNOWN')


def retire_selected(args, installed, site, owner_pin, owner, signer):
    path = args.registry.absolute()
    selection = _decode(customer_site_package.read_regular(args.selection, enrollment.MAX_SELECTION, private=True))
    selected = authentic(selection, owner, domain=enrollment.DOMAIN)
    pin = selected['registration_sha256']
    expected = enrollment.selection_binding(installed, site, owner_pin, args.prefix, path, args.system, pin)
    if selected != expected:
        raise ValueError('retirement selection differs from the installed site')
    applying = signer is not None
    guard = registry.lifecycle(path) if applying else nullcontext()
    mode = 'rw' if applying else 'ro'
    with guard:
        _private(path)
        with closing(sqlite3.connect(path.as_uri()+'?mode='+mode, uri=True, timeout=2)) as db, db:
            db.execute('PRAGMA trusted_schema=OFF')
            db.execute('PRAGMA synchronous=FULL')
            db.execute('BEGIN IMMEDIATE' if applying else 'BEGIN')
            registry.verify_database(db, owner)
            row = db.execute('SELECT revision,envelope FROM revisions WHERE system=? ORDER BY revision DESC LIMIT 1',
                             (args.system,)).fetchone()
            if not row:
                raise ValueError('selected registration missing')
            revision, raw = row
            envelope = _decode(raw)
            value = registry.verified(envelope, owner)
            if value['system_id'] != args.system or value['revision'] != revision or digest(envelope) != pin:
                raise ValueError('selected registration moved')
            recipe = json.loads(enrollment.RECIPE.read_bytes())['deployment']['compose_override']['services']
            enrollment.workload_inventory(value, args.system, recipe)
            active = db.execute('SELECT revision FROM active WHERE system=?', (args.system,)).fetchone()
            claims = db.execute('SELECT engine,kind,native FROM natives WHERE system=?', (args.system,)).fetchall()
            expected_claims = registry.Registry.native_keys(value)
            if active:
                if active != (revision,) or set(claims) != set(expected_claims):
                    raise ValueError('active native claims differ from signed registration')
            elif claims:
                raise ValueError('inactive registration still has native claims')
            review = retirement_review(selection, selected, value)
            reviewed = digest(review)
            if not applying:
                return dict(review=review, reviewed_sha256=reviewed, state='ACTIVE' if active else 'RETIRED',
                            protection='UNKNOWN')
            if reviewed != args.reviewed_sha256:
                raise ValueError('retirement review differs')
            if active:
                registry.release_claims(db, args.system, revision)
            registry.retired_predecessor(db, owner, args.system, pin)
            receipt = signed(retirement_value(review), signer, domain=DOMAIN)
    return dict(receipt=receipt, state='RETIRED', protection='UNKNOWN')
