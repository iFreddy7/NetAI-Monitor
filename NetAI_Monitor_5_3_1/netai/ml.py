"""Perfis JSON de treino: reconstrução determinística sem pickle externo."""
import csv
import hashlib
import json
import math
from pathlib import Path

FEATURES=['ok','latency_ms']
PARAMS={'n_estimators':200,'contamination':'auto','random_state':42,'n_jobs':1}


def confusion(labels,predictions):
    if len(labels)!=len(predictions):raise ValueError('Tamanhos diferentes.')
    if any(v not in (0,1) for v in list(labels)+list(predictions)):
        raise ValueError('Classes devem ser 0 ou 1.')
    tp=sum(y==1 and p==1 for y,p in zip(labels,predictions))
    tn=sum(y==0 and p==0 for y,p in zip(labels,predictions))
    fp=sum(y==0 and p==1 for y,p in zip(labels,predictions))
    fn=sum(y==1 and p==0 for y,p in zip(labels,predictions))
    return {'n':len(labels),'TP':tp,'TN':tn,'FP':fp,'FN':fn,
            'precisao':tp/(tp+fp) if tp+fp else None,
            'revocacao':tp/(tp+fn) if tp+fn else None,
            'f1':2*tp/(2*tp+fp+fn) if 2*tp+fp+fn else None,
            'taxa_falsos_positivos':fp/(fp+tn) if fp+tn else None}


def vector(ok,latency):
    if ok not in (0,1,False,True):raise ValueError('Indicador TCP inválido.')
    value=float(latency) if ok else 0.0
    if not math.isfinite(value) or value<0:raise ValueError('Latência inválida.')
    return [int(ok),value]


def context(target):
    return {k:target[k] for k in ('id','host','port','lab')}


def digest(obj):
    return hashlib.sha256(json.dumps(obj,sort_keys=True,ensure_ascii=False,allow_nan=False,separators=(',',':')).encode()).hexdigest()


def read_rows(path,origin):
    if origin not in ('real','laboratorio'):raise ValueError('Origem inválida.')
    raw=Path(path).read_bytes()
    if len(raw)>10_000_000:raise ValueError('CSV excede 10 MB; selecione uma rodada.')
    with Path(path).open(encoding='utf-8-sig',newline='') as f:rows=list(csv.DictReader(f))
    required={'id','target','epoch','ok','latency_ms','label','origin','rule_alert'}
    if not rows or not required.issubset(rows[0]):raise ValueError('Use samples.csv exportado e rotulado.')
    if len(rows)>10000:raise ValueError('Limite: 10.000 linhas por rodada.')
    if any(r['origin']!=origin for r in rows):raise ValueError('Origem diferente da avaliação solicitada.')
    if len({r['target'] for r in rows})!=1:raise ValueError('Selecione somente um alvo.')
    if len({r['id'] for r in rows})!=len(rows):raise ValueError('IDs duplicados.')
    if any(r['label'] not in ('0','1') for r in rows):raise ValueError('Todas as linhas devem ter revisão humana 0/1.')
    times=[float(r['epoch']) for r in rows]
    if not all(math.isfinite(t) for t in times):raise ValueError('Horário inválido.')
    if any(b<=a for a,b in zip(times,times[1:])):raise ValueError('Mantenha horários estritamente crescentes no CSV.')
    for r in rows:
        if r['ok'] not in ('0','1') or r['rule_alert'] not in ('0','1'):raise ValueError('Indicador inválido no CSV.')
        vector(int(r['ok']),r['latency_ms'])
    return rows,hashlib.sha256(raw).hexdigest()


class Detector:
    def __init__(self,profile):
        from sklearn.ensemble import IsolationForest
        import sklearn
        payload={k:v for k,v in profile.items() if k!='model_id'}
        if profile.get('format')!='netai-training-v1' or profile.get('model_id')!=digest(payload):
            raise ValueError('Perfil inválido ou alterado.')
        if profile['sklearn']!=sklearn.__version__:
            raise ValueError('Versão scikit-learn diferente: treine novamente neste ambiente.')
        if profile['params']!=PARAMS or profile['features']!=FEATURES:raise ValueError('Configuração incompatível.')
        xs=profile['normal_vectors']
        if not 300<=len(xs)<=10000:raise ValueError('Treino exige 300 a 10.000 normais revisados.')
        for x in xs:
            if len(x)!=2 or x[0]!=1 or vector(x[0],x[1])!=x:raise ValueError('Perfil normal inválido.')
        if not math.isfinite(float(profile['train_end'])):raise ValueError('Fim do treino inválido.')
        self.profile=profile
        self.model=IsolationForest(**PARAMS).fit(xs)

    @classmethod
    def train_csv(cls,path,target):
        import sklearn
        origin='laboratorio' if target['lab'] else 'real'
        rows,sha=read_rows(path,origin)
        if any(r['target']!=target['id'] for r in rows):raise ValueError('O CSV pertence a outro alvo.')
        if any(r['label']!='0' or r['ok']!='1' for r in rows):
            raise ValueError('Perfil: somente período normal revisado, com TCP funcionando. Não filtre falhas de uma rodada para fabricar normalidade.')
        profile={'format':'netai-training-v1','context':context(target),'origin':origin,'sklearn':sklearn.__version__,
                 'features':FEATURES,'params':PARAMS,'source_sha256':sha,'train_end':float(rows[-1]['epoch']),
                 'normal_vectors':[vector(int(r['ok']),r['latency_ms']) for r in rows]}
        profile['model_id']=digest(profile)
        return cls(profile)

    def save(self,path):
        path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
        tmp=path.with_suffix('.tmp')
        tmp.write_text(json.dumps(self.profile,ensure_ascii=False,allow_nan=False),encoding='utf-8')
        tmp.replace(path)

    @classmethod
    def load(cls,path,target):
        path=Path(path)
        if path.stat().st_size>2_000_000:raise ValueError('Perfil muito grande.')
        profile=json.loads(path.read_text(encoding='utf-8'))
        if profile['context']!=context(target):raise ValueError('Perfil não corresponde ao alvo, IP, porta e origem.')
        return cls(profile)

    def predict(self,ok,latency,epoch):
        if not math.isfinite(float(epoch)) or epoch<=self.profile['train_end']:
            raise ValueError('Inferência deve ocorrer depois do treino; amostras históricas não são teste futuro.')
        score=float(self.model.decision_function([vector(ok,latency)])[0])
        return {'alert':int(score<0),'score':score,'model_id':self.profile['model_id']}


def evaluate(path,output,origin='real'):
    from sklearn.ensemble import IsolationForest
    import sklearn
    rows,sha=read_rows(path,origin)
    cut=int(len(rows)*.8);train,test=rows[:cut],rows[cut:]
    if len(train)<300 or len(test)<20:raise ValueError('Use pelo menos 375 linhas: 80% treino, com >=300 normais.')
    if any(r['label']!='0' or r['ok']!='1' for r in train):raise ValueError('Os primeiros 80% devem ser normais, TCP funcionando.')
    labels=[int(r['label']) for r in test]
    if set(labels)!={0,1}:raise ValueError('Teste precisa conter normais e anomalias rotuladas.')
    model=IsolationForest(**PARAMS).fit([vector(int(r['ok']),r['latency_ms']) for r in train])
    scores=model.decision_function([vector(int(r['ok']),r['latency_ms']) for r in test])
    pred=[int(s<0) for s in scores];baseline=[int(r['rule_alert']) for r in test]
    report={'status':'avaliacao_'+origin,'origin':origin,'sha256_csv':sha,'sklearn':sklearn.__version__,
            'features':FEATURES,'imputacao':'latencia=0 em falha; indicador ok preservado','params':PARAMS,
            'treino':len(train),'teste':len(test),'train_end':float(train[-1]['epoch']),
            'test_start':float(test[0]['epoch']),'isolation_forest':confusion(labels,pred),'regras':confusion(labels,baseline),
            'predictions':[{'id':r['id'],'label':y,'rule_alert':b,'ai_alert':a,'ai_score':float(s)} for r,y,b,a,s in zip(test,labels,baseline,pred,scores)],
            'limite':'Métricas por amostra; origem e rótulos precisam de evidências externas. Laboratório não demonstra desempenho em produção. O valor do score não é probabilidade.'}
    Path(output).write_text(json.dumps(report,indent=2,ensure_ascii=False,allow_nan=False),encoding='utf-8')
    return report
