"""Monitor de detecção: não executa correções de rede ou serviço."""
import csv
import ipaddress
import json
import math
import socket
import sqlite3
import time
import uuid
APP_VERSION = '5.3.1'
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path


def utc():
    return datetime.now(timezone.utc).isoformat()


def validate_target(name, host, port):
    name, host = name.strip(), host.strip()
    if not name or len(name)>80:
        raise ValueError('Nome obrigatório, até 80 caracteres.')
    ipaddress.ip_address(host)
    port=int(port)
    if not 1<=port<=65535:
        raise ValueError('Porta entre 1 e 65535.')
    return name,host,port


def probe(host, port, timeout=1.5):
    # perf_counter: no Windows com Python 3.12, o relógio monotonic tem resolução de ~15,6 ms
    # (GetTickCount64), o que quantizava a latência em 0/15/16/31 ms.
    start=time.perf_counter()
    try:
        with socket.create_connection((host,port),timeout):
            pass
        return True,round((time.perf_counter()-start)*1000,3),None
    except OSError as exc:
        return False,None,type(exc).__name__+': '+str(exc)


class Store:
    def __init__(self,path):
        self.path=str(path)
        with self.connect() as c:
            c.executescript('''
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS targets(id TEXT PRIMARY KEY,name TEXT,host TEXT,port INTEGER,lab INTEGER);
            CREATE TABLE IF NOT EXISTS samples(id INTEGER PRIMARY KEY,run TEXT,target TEXT,ts TEXT,epoch REAL,
              ok INTEGER,latency_ms REAL,error TEXT,rule_alert INTEGER,label INTEGER,origin TEXT,
              ai_alert INTEGER,ai_score REAL,model_id TEXT,ai_error TEXT);
            CREATE TABLE IF NOT EXISTS incidents(id TEXT PRIMARY KEY,run TEXT,target TEXT,first_failure REAL,
              detected REAL,recovered REAL,status TEXT,origin TEXT);
            CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY,ts TEXT,kind TEXT,detail TEXT);
            CREATE INDEX IF NOT EXISTS ix_samples_target ON samples(target,epoch);
            ''')

    @contextmanager
    def connect(self):
        c=sqlite3.connect(self.path,timeout=10)
        c.row_factory=sqlite3.Row
        try:
            with c:
                yield c
        finally:
            c.close()

    def event(self,kind,detail):
        with self.connect() as c:
            c.execute('INSERT INTO events(ts,kind,detail) VALUES(?,?,?)',(utc(),kind,detail))

    def targets(self):
        with self.connect() as c:
            return [dict(r) for r in c.execute('SELECT * FROM targets ORDER BY lab DESC,name')]

    def add(self,name,host,port,lab=False):
        name,host,port=validate_target(name,host,port)
        key=str(uuid.uuid4())
        with self.connect() as c:
            c.execute('INSERT INTO targets VALUES(?,?,?,?,?)',(key,name,host,port,int(lab)))
        return key

    def label(self,target,a,b,label,note):
        if label not in (0,1) or a>b or len(note.strip())<8:
            raise ValueError('Intervalo, rótulo ou justificativa inválidos.')
        detail={'target':target,'inicio':a,'fim':b,'label':label,'justificativa':note.strip()}
        with self.connect() as c:
            count=c.execute('UPDATE samples SET label=? WHERE target=? AND id BETWEEN ? AND ?',
                            (label,target,a,b)).rowcount
            detail['amostras']=count
            c.execute('INSERT INTO events(ts,kind,detail) VALUES(?,?,?)',
                      (utc(),'rotulacao',json.dumps(detail,ensure_ascii=False)))
        return count

    def export(self,directory,target=None):
        directory=Path(directory);directory.mkdir(parents=True,exist_ok=True)
        with self.connect() as c:
            # Snapshot transacional: todos os CSVs representam o mesmo instante.
            c.execute('BEGIN')
            for table in ('targets','samples','incidents','events'):
                sql='SELECT * FROM '+table
                args=()
                if target and table!='events':
                    sql+=' WHERE '+('id' if table=='targets' else 'target')+'=?'
                    args=(target,)
                sql+=' ORDER BY '+('id' if table!='targets' else 'name')
                cur=c.execute(sql,args)
                with (directory/(table+'.csv')).open('w',newline='',encoding='utf-8-sig') as f:
                    w=csv.writer(f);w.writerow([x[0] for x in cur.description]);w.writerows(cur)
        with self.connect() as c:
            backup=sqlite3.connect(str(directory/'evidencias.sqlite'))
            try:c.backup(backup)
            finally:backup.close()
        (directory/'metricas.json').write_text(json.dumps(self.metrics(),indent=2,ensure_ascii=False),encoding='utf-8')
        # O backup e métricas abrangem o banco; o filtro seleciona somente CSVs por alvo.

    def metrics(self):
        from .ml import confusion
        with self.connect() as c:
            incidents=[dict(r) for r in c.execute('SELECT * FROM incidents')]
            samples=[dict(r) for r in c.execute('SELECT * FROM samples WHERE label IN (0,1)')]
            induced=[json.loads(r['detail']) for r in c.execute("SELECT detail FROM events WHERE kind='falha_induzida'")]
        result={}
        for origin in ('real','laboratorio'):
            rows=[r for r in incidents if r['origin']==origin]
            labeled=[r for r in samples if r['origin']==origin]
            ai=[r for r in labeled if r['ai_alert'] is not None]
            delays=[]
            for r in rows:
                starts=[e['epoch'] for e in induced if e['target']==r['target'] and e['run']==r['run'] and e['epoch']<=r['first_failure']]
                if starts:delays.append(round(r['detected']-max(starts),4))
            result[origin]={
                'incidentes':len(rows),'restabelecidos':sum(r['status']=='restabelecido' for r in rows),
                'inconclusivos':sum(r['status']=='inconclusivo' for r in rows),
                'intervencao_ate_deteccao_s':delays,
                'primeira_falha_ate_confirmacao_s':[round(r['detected']-r['first_failure'],4) for r in rows],
                'confirmacao_ate_restabelecimento_s':[round(r['recovered']-r['detected'],4) for r in rows if r['recovered'] is not None],
                'amostras_rotuladas':len(labeled),'amostras_com_ia':len(ai),
                'regras_em_todos_rotulados':confusion([r['label'] for r in labeled],[r['rule_alert'] for r in labeled]),
                'ia_no_subconjunto_com_modelo':confusion([r['label'] for r in ai],[r['ai_alert'] for r in ai]),
                'regras_no_mesmo_subconjunto_ia':confusion([r['label'] for r in ai],[r['rule_alert'] for r in ai])}
        result['limite']='Métricas descritivas do histórico, não teste independente. Compare abordagens no mesmo subconjunto. Restabelecimento não significa reparo automático.'
        return result


class Engine:
    def __init__(self,store,failures=3,recovery=2,max_gap=90,detectors=None):
        if failures<1 or recovery<1 or max_gap<=0:raise ValueError('Limiares inválidos.')
        self.store,self.failures,self.recovery,self.max_gap=store,failures,recovery,max_gap
        self.detectors=detectors or {}
        self.run=str(uuid.uuid4());self.states={}
        self.store.event('inicio',json.dumps({'run':self.run,'escopo':'somente_deteccao','falhas':failures,'boas':recovery}))

    def _inconclusive(self,incident):
        if incident:
            with self.store.connect() as c:
                c.execute("UPDATE incidents SET status='inconclusivo' WHERE id=? AND status='aberto'",(incident,))

    def finish(self):
        for s in self.states.values():self._inconclusive(s['incident'])
        self.states={}
        self.store.event('fim',self.run)

    def accept(self,target,ok,latency,error=None,epoch=None):
        now=time.time() if epoch is None else float(epoch)
        if not math.isfinite(now):raise ValueError('Horário inválido.')
        if ok and (latency is None or not math.isfinite(float(latency)) or latency<0):
            raise ValueError('Latência inválida para conexão bem-sucedida.')
        key=target['id'];origin='laboratorio' if target['lab'] else 'real'
        s=self.states.setdefault(key,{'bad':0,'good':0,'first':None,'incident':None,'last':None,'ai':None})
        if s['last'] is not None:
            if now<=s['last']:raise ValueError('Amostras devem ter horários crescentes por alvo.')
            if now-s['last']>self.max_gap:
                self._inconclusive(s['incident']);self.store.event('lacuna',json.dumps({'target':key,'run':self.run}))
                s.update(bad=0,good=0,first=None,incident=None,ai=None)
        s['last']=now
        if ok:
            s['bad']=0;s['first']=None;s['good']+=1
            if s['incident'] and s['good']>=self.recovery:
                with self.store.connect() as c:
                    c.execute("UPDATE incidents SET recovered=?,status='restabelecido' WHERE id=?",(now,s['incident']))
                self.store.event('restabelecimento',s['incident']);s['incident']=None
        else:
            s['good']=0;s['bad']+=1
            if s['first'] is None:s['first']=now
            if not s['incident'] and s['bad']>=self.failures:
                iid=str(uuid.uuid4());s['incident']=iid
                with self.store.connect() as c:
                    c.execute('INSERT INTO incidents VALUES(?,?,?,?,?,?,?,?)',
                              (iid,self.run,key,s['first'],now,None,'aberto',origin))
                self.store.event('incidente',iid)
        ai_alert=ai_score=model_id=ai_error=None
        detector=self.detectors.get(key)
        if detector:
            try:
                prediction=detector.predict(ok,latency,epoch=now)
                ai_alert,ai_score,model_id=prediction['alert'],prediction['score'],prediction['model_id']
                if ai_alert!=s['ai']:
                    self.store.event('ia_alerta' if ai_alert else 'ia_padrao',json.dumps({'run':self.run,'target':key,'model_id':model_id,'score':ai_score}))
                s['ai']=ai_alert
            except Exception as exc:
                ai_error=type(exc).__name__+': '+str(exc)
                self.store.event('erro_ia',json.dumps({'target':key,'erro':ai_error}))
        rule_alert=int(s['incident'] is not None)
        with self.store.connect() as c:
            cur=c.execute('''INSERT INTO samples(run,target,ts,epoch,ok,latency_ms,error,rule_alert,label,origin,ai_alert,ai_score,model_id,ai_error)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)''',
                (self.run,key,utc(),now,int(ok),latency,error,rule_alert,None,origin,ai_alert,ai_score,model_id,ai_error))
            sample_id=cur.lastrowid
        return {'status':'Incidente' if s['incident'] else ('Respondendo' if ok else 'Suspeita'),
                'rule_alert':rule_alert,'ai_alert':ai_alert,'ai_score':ai_score,'ai_error':ai_error,'sample_id':sample_id}
