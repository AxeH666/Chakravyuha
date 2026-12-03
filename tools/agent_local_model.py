"""Owner-local bounded inference. No remote endpoint, download, SDK key or cloud fallback."""
import http.client
import json
import socket
import threading
import time

from chakravyuh.evidence import canonical,digest

ORIGIN='http://127.0.0.1:11434'
MODEL='qwen3:1.7b'
MODEL_SHA256='8f68893c685c3ddff2aa3fffce2aa60a30bb2da65ca488b61fff134a4d1730e7'
TOOLS={'read_company'}
CALL_BUDGETS={'default':12,'scoped-response-v1':16}


class LocalModel:
    def __init__(self,*,limit=12,profile='default'):
        if (type(profile) is not str or profile not in CALL_BUDGETS
                or type(limit) is not int or not 1<=limit<=CALL_BUDGETS[profile]):
            raise ValueError('bounded inference budget required')
        self.profile=profile
        self.limit,self.calls=limit,[]
        self.check()

    def request(self,path,payload=None):
        if path not in ('/api/tags','/api/show','/api/chat'):raise ValueError('finite model endpoint required')
        raw=None if payload is None else canonical(payload)
        if raw and len(raw)>32768:raise ValueError('model input budget exceeded')
        seconds=45 if path=='/api/chat' else 5
        connection=http.client.HTTPConnection('127.0.0.1',11434,timeout=4)
        expired=threading.Event();owned=[None];lock=threading.Lock();started=time.monotonic()
        def close_owned():
            expired.set()
            with lock:
                peer=owned[0]
                if peer is not None:
                    try:peer.shutdown(socket.SHUT_RDWR)
                    except OSError:pass
                    peer.close()
        timer=threading.Timer(seconds,close_owned);timer.daemon=True;timer.start()
        try:
            connection.connect()
            with lock:
                owned[0]=connection.sock
                if expired.is_set():raise TimeoutError('local model deadline')
                connection.sock.settimeout(seconds)
            connection.request('GET' if payload is None else 'POST',path,body=raw,headers={'Content-Type':'application/json'})
            response=connection.getresponse()
            if response.status!=200:raise ValueError('local model response refused; no redirect/fallback')
            raw=response.read(65537)
            if expired.is_set() or time.monotonic()-started>seconds:raise TimeoutError('local model deadline')
            if len(raw)>65536:raise ValueError('model response budget exceeded')
            return json.loads(raw)
        finally:
            timer.cancel();timer.join();connection.close()

    def check(self):
        tags=self.request('/api/tags')
        selected=[row for row in tags['models'] if row['name']==MODEL]
        if len(selected)!=1 or selected[0]['digest']!=MODEL_SHA256:
            raise ValueError('existing local model pin differs; no inference')

    def __call__(self,payload):
        if len(self.calls)>=self.limit:raise ValueError('local inference budget exhausted')
        if (not isinstance(payload,dict) or set(payload)!={'messages','tools'}
                or not isinstance(payload['messages'],list) or not 1<=len(payload['messages'])<=12
                or not isinstance(payload['tools'],list) or len(payload['tools'])!=1
                or payload['tools'][0].get('function',{}).get('name') not in TOOLS):
            raise ValueError('finite local model request required')
        self.check();started=time.monotonic_ns()
        row=dict(slot=len(self.calls)+1,request_sha256=digest(payload),model=MODEL,model_sha256=MODEL_SHA256,
            endpoint=ORIGIN,state='attempted',remote_calls=0)
        self.calls.append(row)
        try:
            value=self.request('/api/chat',dict(model=MODEL,stream=False,think=False,keep_alive='30s',
                options=dict(num_ctx=2048,num_predict=160,num_thread=4,temperature=0),**payload))
            self.check()
            if value.get('model')!=MODEL or value.get('done') is not True or not isinstance(value.get('message'),dict):
                raise ValueError('incomplete local inference')
            message=value['message']
            if not isinstance(message.get('content',''),str) or len(message.get('tool_calls',[]))>1:
                raise ValueError('bounded local output required')
            row.update(state='completed',response_sha256=digest(value),elapsed_ns=time.monotonic_ns()-started,
                prompt_tokens=value.get('prompt_eval_count'),output_tokens=value.get('eval_count'))
            # Thinking/content transcripts never enter the public evidence index.
            return {k:v for k,v in message.items() if k in ('content','tool_calls')}
        except Exception as error:
            row.update(state='failed',error=type(error).__name__,elapsed_ns=time.monotonic_ns()-started)
            raise
