"""Serve an owner-enrolled historical agent capture through authenticated ChakraView."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import signal
import threading
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh import runtime
from chakravyuh.dashboard_lab import browser_pki
from chakravyuh.inventory import Inventory, historical
from chakravyuh.operator_api import Account,Incident,OperatorAPI
from tools.agent_report_capture import load
from tools.application_profiles import save_private


def serve(package,directory,*,seconds=900,inventory_only=False):
    if type(seconds) is not int or not 1<=seconds<=1800:raise ValueError('finite viewer lifetime required')
    directory=Path(directory).absolute()
    if not directory.resolve().is_relative_to(runtime.ROOT/'.local'):raise ValueError('private local session required')
    directory.parent.mkdir(parents=True,exist_ok=True,mode=0o700);directory.mkdir(mode=0o700)
    reporter,config=load(package)
    reporter.loader_tails=config['tails']
    system=historical(reporter,kind='agent')
    pki=browser_pki(directory);token=secrets.token_hex(32)
    incidents=[] if inventory_only else [Incident(reporter.verifier.id,reporter,view=reporter.view)]
    account=Account('owner-viewer',hashlib.sha256(token.encode()).hexdigest(),'viewer',
        frozenset(item.id for item in incidents),time.time_ns()+seconds*1_000_000_000,
        system_grants=frozenset({system.identity}))
    api=OperatorAPI(directory,accounts=[account],incidents=incidents,inventory=Inventory([system]),
        audit_key=Ed25519PrivateKey.generate(),certificate=pki/'server.crt',private_key=pki/'server.key',dashboard=True)
    save_private(directory/'session.json',dict(origin=api.origin,token=token,expires_ns=account.expires_ns,
        incident=reporter.verifier.id if incidents else None,mode='HISTORICAL_REPLAY',mutation='unavailable for historical captures'))
    api.start();return api


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--package',type=Path,required=True);parser.add_argument('--session',type=Path,required=True)
    parser.add_argument('--seconds',type=int,default=900)
    parser.add_argument('--inventory-only',action='store_true')
    args=parser.parse_args();os.umask(0o077)
    api=serve(args.package,args.session,seconds=args.seconds,inventory_only=args.inventory_only)
    print(api.origin,flush=True);print('Private access token: '+str(args.session/'session.json'),flush=True)
    stopped=threading.Event()
    def stop(*_):stopped.set()
    signal.signal(signal.SIGINT,stop);signal.signal(signal.SIGTERM,stop)
    try:stopped.wait(args.seconds)
    finally:api.close()


if __name__=='__main__':main()
