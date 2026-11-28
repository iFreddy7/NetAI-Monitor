"""Ensaio técnico TCP real em loopback; não é experimento em rede de produção.
As intervenções são do executor do experimento, não da Engine de detecção.
"""
import argparse
import json
import platform
import statistics
import sys
import time
from pathlib import Path
from netai.core import Store,Engine,probe,utc,APP_VERSION
from netai.lab import Lab
from netai.ml import Detector,evaluate


def run(directory,interval=.02):
    directory=Path(directory)
    directory.mkdir(parents=True,exist_ok=False)
    store=Store(directory/'laboratorio.sqlite')
    lab=Lab();records=[]
    try:
        lab.start();store.add('LAB LOOPBACK - ensaio técnico','127.0.0.1',lab.port,True)
        target=store.targets()[0];engine=Engine(store)
        def collect():
            start=time.monotonic()
            ok,ms,err=probe(target['host'],target['port'])
            r=engine.accept(target,ok,ms,err)
            time.sleep(max(0,interval-(time.monotonic()-start)))
            return r
        for _ in range(320):collect()
        store.label(target['id'],1,320,0,'Período inicial: listener mantido ativo pelo executor; sem falhas induzidas.')
        store.export(directory/'treino',target['id'])
        detector=Detector.train_csv(directory/'treino/samples.csv',target)
        detector.save(directory/'perfil_laboratorio.json')
        engine.detectors[target['id']]=Detector.load(directory/'perfil_laboratorio.json',target)
        for episode in range(10):
            when=lab.fail()
            store.event('falha_induzida',json.dumps({'target':target['id'],'epoch':when,'run':engine.run,'episode':episode+1}))
            bad=[collect() for _ in range(4)]
            # O monitor não pode reabrir o listener. Verificação antes da restauração.
            if lab.server is not None or probe(target['host'],target['port'])[0]:
                raise AssertionError('Serviço foi restabelecido sem intervenção do executor.')
            store.label(target['id'],bad[0]['sample_id'],bad[-1]['sample_id'],1,'Listener desligado por intervenção registrada do executor, independente das predições.')
            restored=time.time()
            lab.start()  # ação explícita do executor; não há ação no código de detecção
            store.event('restauracao_manual',json.dumps({'target':target['id'],'epoch':restored,'run':engine.run,'episode':episode+1,'executor':'script_de_experimento'}))
            good=[collect() for _ in range(4)]
            store.label(target['id'],good[0]['sample_id'],good[-1]['sample_id'],0,'Listener religado pelo executor; período de serviço disponível segundo protocolo.')
            records.append({'episode':episode+1,'failure_requested':when,'restore_requested':restored,'without_automatic_repair':True})
        engine.finish()
        store.export(directory/'evidencias',target['id'])
        comparison=evaluate(directory/'evidencias/samples.csv',directory/'Comparacao_Laboratorio.json',origin='laboratorio')
        metrics=store.metrics()['laboratorio'];delays=metrics['intervencao_ate_deteccao_s']
        summary={'scope':'ensaio_tecnico_loopback','timestamp_utc':utc(),'version':APP_VERSION,
                 'environment':{'os':platform.system(),'release':platform.release(),'python':sys.version},
                 'requested_interval_s':interval,'samples':400,'train':320,'test':80,'episodes':records,
                 'results':{'incidents':metrics['incidentes'],'restored':metrics['restabelecidos'],
                            'detection_delay_s':{'values':delays,'median':statistics.median(delays) if delays else None,'min':min(delays) if delays else None,'max':max(delays) if delays else None},
                            'isolation_forest':comparison['isolation_forest'],'rules':comparison['regras']},
                 'limits':[f'Conexões TCP reais em 127.0.0.1; mesma máquina ({platform.system()} {platform.release()}), sem tráfego de produção.',
                           'Rótulos definidos pelo estado induzido pelo executor; não são avaliação humana de incidentes externos.',
                           'Intervalo acelerado para teste técnico; os tempos não estimam o desempenho no intervalo gráfico de 3 s.',
                           'Primeira amostra boa mantém incidente aberto; isso pode contar como falso positivo por amostra.',
                           'Resultado de laboratório não comprova generalização ou superioridade da IA.']}
        with store.connect() as c:
            predicted=[dict(r) for r in c.execute('SELECT epoch,ai_alert FROM samples WHERE ai_alert IS NOT NULL')]
        ai_delays=[]
        for episode in records:
            hits=[r['epoch'] for r in predicted if r['ai_alert']==1 and episode['failure_requested']<=r['epoch']<episode['restore_requested']]
            ai_delays.append(round(min(hits)-episode['failure_requested'],4) if hits else None)
        summary['results']['ai_first_flag_after_intervention_s']=ai_delays
        summary['limits'].append('Tempo da IA: primeira amostra marcada após a intervenção, não necessariamente início de um novo alerta; há falsos alertas anteriores.')
        (directory/'Resumo_Experimento.json').write_text(json.dumps(summary,indent=2,ensure_ascii=False),encoding='utf-8')
        return summary
    finally:lab.stop()

if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--output');args=parser.parse_args()
    output=Path(args.output) if args.output else Path.home()/'NetAI_Monitor_Deteccao'/'experimentos'/time.strftime('%Y%m%d_%H%M%S')
    output.parent.mkdir(parents=True,exist_ok=True)
    report=run(output)
    print(json.dumps(report['results'],indent=2,ensure_ascii=False))
    print('Evidências salvas em:',output)
