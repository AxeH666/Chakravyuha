"""Collect a predeclared revoked-file cohort; never grant or revoke access.

The current native environment is blocked. This tool requires an actual signed
revocation receipt and a successful, recent five-minute clock preflight before
constructing its phone observer. Failed/incomplete attempts remain on disk.
"""
import argparse
from hashlib import sha256
import math
import os
from pathlib import Path
import secrets
import time

from chakravyuh.adapters.android_file_cohort import (
    COUNT,DEADLINE_NS,INTERVAL_NS,MANIFEST,SEAL,manifest,verify_cohort,verify_sealed_bundle,
)
from chakravyuh.adapters.workload import sign
from chakravyuh.authority_clock import DeadlineEpoch
from chakravyuh.decision_log import _decode,_private
from chakravyuh.evidence import canonical,digest
from chakravyuh.response_broker import BrokerDenied
from tools.android_camera_setup import write_private
from tools.android_file_grant_lab import context
from tools.android_file_grant_verify import NativeObserver
from tools.android_file_view import load,trust
from tools.android_wifi_check import private_address


def preflight(path,now_ns=time.time_ns):
    path=_private(Path(path))
    value=load(path)
    elapsed=value.get('elapsed_seconds')
    if (value.get('result')!='PASS' or value.get('requested_seconds')!=300
            or type(elapsed) not in (int,float) or not math.isfinite(elapsed) or not 300<=elapsed<=3600
            or type(value.get('samples')) is not int or value['samples']<2500
            or value.get('failure') is not None or value.get('phone_calls') is not False
            or not 0<=now_ns()-path.stat().st_mtime_ns<=600_000_000_000):
        raise BrokerDenied('successful recent five-minute continuity preflight required; no phone call')
    return sha256(path.read_bytes()).hexdigest()


class Collector:
    """One phone status increment, one independently measured sibling read per slot."""
    def __init__(self,*,directory,observer,verifier,plan,ticket,receipt,clock=None,
                 now_ns=time.time_ns,monotonic_ns=time.monotonic_ns,sleep=time.sleep):
        self.observer,self.verifier,self.plan,self.ticket,self.receipt=observer,verifier,plan,ticket,receipt
        self.manifest=manifest(plan,ticket,receipt,verifier)
        self.directory=Path(directory);self.directory.mkdir(mode=0o700)
        self.clock=clock or DeadlineEpoch();self.epoch=self.clock.challenge()
        self.now_ns,self.monotonic_ns,self.sleep=now_ns,monotonic_ns,sleep
        self.started=monotonic_ns();self.until=min(self.manifest['expires_ns'],now_ns()+300_000_000_000)
        self.points=[];self.baseline=None;self.last_slot=0
        self.log('prepared',manifest_sha256=digest(plan))
        for name,value in (('manifest.json',plan),('ticket.json',ticket),('receipt.json',receipt)):
            write_private(self.directory/name,canonical(value))

    def log(self,event,**values):
        row=dict(event=event,recorded_ns=self.now_ns(),monotonic_ns=self.monotonic_ns(),**values)
        path=self.directory/'attempts.jsonl'
        with open(path,'ab',opener=lambda p,f:os.open(p,f,0o600)) as out:out.write(canonical(row)+b'\n')
        print(canonical(row).decode(),flush=True)

    def live(self):
        self.clock.check(self.epoch,self.until)
        if self.monotonic_ns()-self.started>300_000_000_000:
            raise BrokerDenied('cohort observation window elapsed')

    def collect(self):
        try:
            self.live();self.baseline=self.observer.capture();self.live()
            first=self.verifier._native(self.baseline);phone=first['phone'];origin=phone['iphone_denials']
            if (phone['grant_revision']!=self.manifest['expected_revision'] or not phone['authority_connected']
                    or phone['issuer_epoch']!=self.receipt['value']['state']['issuer_epoch']):
                raise BrokerDenied('native baseline lacks exact revoked authority')
            write_private(self.directory/'baseline.json',canonical(self.baseline))
            self.log('ready_for_iphone',command='python3 chakra-file-grants.pyz --expect denied --count 50 --interval-seconds 3',
                baseline_counter=origin,baseline_sibling_control='recorded separately; not one of the 50 cohort reads')
            while self.last_slot<COUNT:
                self.live();status=self.observer.phone.status(timeout=5);self.live()
                count=status.get('iphone_denials')
                if type(count) is not int or status.get('session')!=phone['session']:
                    raise BrokerDenied('native session or counter differs')
                if count==origin+self.last_slot:
                    self.sleep(.1);continue
                if count!=origin+self.last_slot+1:
                    raise BrokerDenied('missed or overlapping native request; no filtering/retry')
                started=self.monotonic_ns();point=self.observer.capture();self.live()
                elapsed=self.monotonic_ns()-started;value=self.verifier._native(point);latest=value['phone']
                if (elapsed>DEADLINE_NS or latest['iphone_denials']!=count
                        or latest['grant_revision']!=self.manifest['expected_revision']
                        or latest['last_denied_client']!='iphone' or latest['session']!=phone['session']
                        or latest['issuer_epoch']!=phone['issuer_epoch'] or not latest['authority_connected']):
                    raise BrokerDenied('request observation changed or exceeded deadline')
                self.last_slot+=1;self.points.append(point)
                write_private(self.directory/f'native-{self.last_slot:02}.json',canonical(point))
                self.log('native_slot',slot=self.last_slot,path=latest['last_denied_path'],elapsed_ns=elapsed,source_sha256=digest(point))
            self.log('native_capture_finished',slots=self.last_slot,client_receipt='pending independent owner export; no seal yet')
            return self.points
        except Exception as error:
            self.log('failed',slots=self.last_slot,error=type(error).__name__,detail=str(error)[:120])
            raise
        finally:self.clock.close()


def prepare(args):
    directory,_envelope,_owner,verifier=trust(args.report_directory)
    _root,keys,scope,_binding,_admitted=context(args.fixture)
    if scope!=verifier.scope or any(keys[k].public_bytes_raw()!=verifier.keys[k].public_bytes_raw() for k in keys):
        raise BrokerDenied('cohort report and fixture authority differ')
    ticket,receipt=load(args.ticket),load(args.receipt)
    now=time.time_ns()
    value=dict(schema='android-file-cohort-v1',cohort_id=secrets.token_hex(16),
        report_registration=digest(verifier.envelope),scope_id=digest(scope),cycle=args.cycle,count=COUNT,
        source_revision=args.source_revision,apk_sha256=args.apk_sha256,
        revocation_request=receipt['value']['request_id'],ticket_sha256=digest(ticket),receipt_sha256=digest(receipt),
        expected_revision=receipt['value']['state']['revision'],starts_ns=now,expires_ns=now+900_000_000_000,
        observation_deadline_ns=DEADLINE_NS,interval_ns=INTERVAL_NS)
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    enrollment=Path(_private(args.fixture/'enrollment-path').read_text())
    key=Ed25519PrivateKey.from_private_bytes(_private(enrollment/'owner.key').read_bytes())
    if key.public_key().public_bytes_raw()!=verifier.owner.public_bytes_raw():raise BrokerDenied('cohort owner identity differs')
    envelope=sign(value,key,MANIFEST);manifest(envelope,ticket,receipt,verifier)
    write_private(args.output,canonical(envelope));print(digest(envelope))


def collect(args):
    preflight_id=preflight(args.clock_preflight)
    _directory,_envelope,_owner,verifier=trust(args.report_directory)
    ticket,receipt,plan=load(args.ticket),load(args.receipt),load(args.manifest)
    value=manifest(plan,ticket,receipt,verifier)
    if not value['starts_ns']<=time.time_ns()<value['expires_ns']:
        raise BrokerDenied('cohort manifest is not current; no phone call')
    _root,keys,scope,_binding,admitted=context(args.fixture)
    if scope!=verifier.scope or not admitted(scope,time.time_ns()) or any(keys[k].public_bytes_raw()!=verifier.keys[k].public_bytes_raw() for k in keys):
        raise BrokerDenied('cohort fixture authority differs')
    observer=NativeObserver(args.fixture,args.address,args.windows_python)
    collector=Collector(directory=args.directory,observer=observer,verifier=verifier,plan=plan,ticket=ticket,receipt=receipt)
    collector.log('preflight_reference',sha256=preflight_id)
    collector.collect()


def seal(args):
    _directory,_envelope,_owner,verifier=trust(args.report_directory)
    directory=_private(args.directory.absolute(),directory=True)
    plan,ticket,receipt,baseline=(load(directory/name) for name in ('manifest.json','ticket.json','receipt.json','baseline.json'))
    points=[load(directory/f'native-{i:02}.json') for i in range(1,COUNT+1)]
    raw=_private(args.iphone).read_bytes()
    if len(raw)>65536:raise BrokerDenied('bounded client cohort receipt required')
    rows=[_decode(line) for line in raw.splitlines()]
    value=verify_cohort(plan,ticket,receipt,baseline,points,rows,verifier)
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    key=Ed25519PrivateKey.from_private_bytes(_private(args.fixture/'verifier/signing.key').read_bytes())
    if key.public_key().public_bytes_raw()!=verifier.keys['verifier'].public_bytes_raw():raise BrokerDenied('cohort verifier identity differs')
    artifact=dict(manifest=plan,ticket=ticket,receipt=receipt,baseline=baseline,snapshots=points,client_rows=rows,seal=sign(value,key,SEAL))
    verify_sealed_bundle(artifact,verifier)
    write_private(args.output,canonical(artifact));print(canonical(value).decode())


def main():
    parser=argparse.ArgumentParser(description=__doc__);sub=parser.add_subparsers(dest='command',required=True)
    for name,action in (('prepare',prepare),('collect',collect),('seal',seal)):
        part=sub.add_parser(name);part.add_argument('--report-directory',type=Path,required=True)
        part.add_argument('--fixture',type=Path,required=True);part.set_defaults(run=action)
        if name in ('prepare','collect'):
            part.add_argument('--ticket',type=Path,required=True);part.add_argument('--receipt',type=Path,required=True)
        if name=='prepare':
            part.add_argument('--cycle',type=int,choices=(1,2),required=True);part.add_argument('--source-revision',required=True)
            part.add_argument('--apk-sha256',required=True);part.add_argument('--output',type=Path,required=True)
        elif name=='collect':
            part.add_argument('--directory',type=Path,required=True);part.add_argument('--manifest',type=Path,required=True)
            part.add_argument('--clock-preflight',type=Path,required=True);part.add_argument('--address',type=private_address,required=True)
            part.add_argument('--windows-python',type=Path,required=True)
        else:
            part.add_argument('--directory',type=Path,required=True);part.add_argument('--iphone',type=Path,required=True);part.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();args.run(args)


if __name__=='__main__':main()
