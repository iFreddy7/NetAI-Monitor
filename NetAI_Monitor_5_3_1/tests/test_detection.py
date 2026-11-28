import ast
import statistics
import csv
import inspect
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock
from netai.core import Store, Engine, probe, validate_target
from netai.lab import Lab
from netai.ml import Detector, confusion, evaluate, read_rows


def fixture(path,target='t',origin='real',n=400):
    with Path(path).open('w',newline='',encoding='utf-8') as f:
        w=csv.writer(f);w.writerow(['id','target','epoch','ok','latency_ms','label','origin','rule_alert'])
        for i in range(n):
            bad=i>=350
            w.writerow([i,target,i,0 if bad else 1,'' if bad else 10+i%7,int(bad),origin,int(bad)])


class DetectionTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)
        self.store=Store(self.root/'s.sqlite');self.store.add('Teste','127.0.0.1',9876)
        self.t=self.store.targets()[0]
    def tearDown(self):self.tmp.cleanup()
    def incidents(self):
        with self.store.connect() as c:return [dict(r) for r in c.execute('SELECT * FROM incidents')]
    def normal_csv(self):
        p=self.root/'n.csv';fixture(p,self.t['id'],n=320);return p
    def test_three_failures(self):
        e=Engine(self.store)
        for i in range(2):self.assertEqual(e.accept(self.t,False,None,epoch=i)['status'],'Suspeita')
        self.assertFalse(self.incidents());self.assertEqual(e.accept(self.t,False,None,epoch=2)['status'],'Incidente')
    def test_two_good_to_close(self):
        e=Engine(self.store)
        for i in range(3):e.accept(self.t,False,None,epoch=i)
        self.assertEqual(e.accept(self.t,True,1,epoch=3)['rule_alert'],1)
        self.assertEqual(e.accept(self.t,True,1,epoch=4)['rule_alert'],0)
        self.assertEqual(self.incidents()[0]['status'],'restabelecido')
    def test_isolated_failures(self):
        e=Engine(self.store)
        for i,ok in enumerate([False,True]*3):e.accept(self.t,ok,1 if ok else None,epoch=i)
        self.assertFalse(self.incidents())
    def test_gap_marks_inconclusive(self):
        e=Engine(self.store)
        for i in range(3):e.accept(self.t,False,None,epoch=i)
        e.accept(self.t,True,1,epoch=200)
        self.assertEqual(self.incidents()[0]['status'],'inconclusivo')
        self.assertIsNone(self.incidents()[0]['recovered'])
    def test_stop_marks_inconclusive(self):
        e=Engine(self.store)
        for i in range(3):e.accept(self.t,False,None,epoch=i)
        e.finish();self.assertEqual(self.incidents()[0]['status'],'inconclusivo')
    def test_targets_independent(self):
        self.store.add('Segundo','127.0.0.1',9877);t2=self.store.targets()[0]
        if t2['id']==self.t['id']:t2=self.store.targets()[1]
        e=Engine(self.store)
        for i in range(2):
            e.accept(self.t,False,None,epoch=i);e.accept(t2,False,None,epoch=i)
        self.assertFalse(self.incidents())
    def test_no_repair_api(self):
        params=inspect.signature(Engine).parameters
        self.assertNotIn('repair',params);self.assertNotIn('mode',params)
        src=inspect.getsource(Engine)
        self.assertNotIn('subprocess',src);self.assertNotIn('lab.start',src)
    def test_no_model_not_normal(self):
        r=Engine(self.store).accept(self.t,True,1,epoch=1)
        self.assertIsNone(r['ai_alert'])
    def test_ai_error_does_not_stop_rules(self):
        d=Mock();d.predict.side_effect=ValueError('modelo inválido')
        e=Engine(self.store,detectors={self.t['id']:d})
        for i in range(3):r=e.accept(self.t,False,None,epoch=i)
        self.assertEqual(r['rule_alert'],1);self.assertIsNotNone(r['ai_error'])
    def test_label_and_export(self):
        Engine(self.store).accept(self.t,True,2,epoch=1)
        self.assertEqual(self.store.label(self.t['id'],1,1,0,'Controle externo normal'),1)
        self.store.export(self.root/'out',self.t['id'])
        self.assertTrue((self.root/'out/evidencias.sqlite').exists())
        self.assertEqual(self.store.metrics()['real']['amostras_rotuladas'],1)
    def test_invalid_ip(self):
        with self.assertRaises(ValueError):validate_target('T','example.com',80)
    def test_nonfinite_latency(self):
        with self.assertRaises(ValueError):Engine(self.store).accept(self.t,True,float('nan'),epoch=1)
    def test_nonincreasing_time(self):
        e=Engine(self.store);e.accept(self.t,True,1,epoch=1)
        with self.assertRaises(ValueError):e.accept(self.t,True,1,epoch=1)
    def test_confusion(self):
        r=confusion([0,0,1,1],[0,1,0,1]);self.assertEqual((r['TP'],r['TN'],r['FP'],r['FN']),(1,1,1,1))
    def test_empty_metrics_not_zero(self):self.assertIsNone(confusion([],[])['precisao'])
    def test_mismatched_lengths(self):
        with self.assertRaises(ValueError):confusion([0],[])
    def test_train_save_load_live(self):
        d=Detector.train_csv(self.normal_csv(),self.t);p=self.root/'m.json';d.save(p)
        loaded=Detector.load(p,self.t)
        self.assertEqual(d.predict(True,11,epoch=500),loaded.predict(True,11,epoch=500))
        e=Engine(self.store,detectors={self.t['id']:loaded});r=e.accept(self.t,True,11,epoch=500)
        self.assertIn(r['ai_alert'],(0,1))
        with self.store.connect() as c:self.assertIsNotNone(c.execute('SELECT model_id FROM samples').fetchone()[0])
    def test_profile_context_mismatch(self):
        d=Detector.train_csv(self.normal_csv(),self.t);p=self.root/'m.json';d.save(p)
        changed=dict(self.t,port=9999)
        with self.assertRaises(ValueError):Detector.load(p,changed)
    def test_profile_tamper(self):
        d=Detector.train_csv(self.normal_csv(),self.t);p=self.root/'m.json';d.save(p)
        obj=json.loads(p.read_text(encoding='utf-8'));obj['train_end']=1;p.write_text(json.dumps(obj),encoding='utf-8')
        with self.assertRaises(ValueError):Detector.load(p,self.t)
    def test_no_training_data_as_future(self):
        d=Detector.train_csv(self.normal_csv(),self.t)
        with self.assertRaises(ValueError):d.predict(True,11,epoch=300)
    def test_small_training_rejected(self):
        p=self.root/'tiny.csv';fixture(p,self.t['id'],n=20)
        with self.assertRaises(ValueError):Detector.train_csv(p,self.t)
    def test_evaluation_temporal_synthetic(self):
        p=self.root/'fixture.csv';fixture(p)
        r=evaluate(p,self.root/'r.json');self.assertEqual((r['treino'],r['teste']),(320,80))
        self.assertLess(r['train_end'],r['test_start'])
    def test_lab_origin_explicit(self):
        p=self.root/'fixture.csv';fixture(p,origin='laboratorio')
        with self.assertRaises(ValueError):evaluate(p,self.root/'r.json')
        self.assertEqual(evaluate(p,self.root/'r.json',origin='laboratorio')['origin'],'laboratorio')
    def test_missing_labels_rejected(self):
        p=self.root/'fixture.csv';fixture(p);p.write_text(p.read_text(encoding='utf-8').replace(',0,real,',',,real,'),encoding='utf-8')
        with self.assertRaises(ValueError):evaluate(p,self.root/'r.json')
    def test_duplicate_id_rejected(self):
        p=self.root/'fixture.csv';fixture(p);s=p.read_text(encoding='utf-8');lines=s.splitlines();lines[2]=lines[1];p.write_text('\n'.join(lines),encoding='utf-8')
        with self.assertRaises(ValueError):read_rows(p,'real')
    def test_probe_uses_high_resolution_clock(self):
        # Regressão da validação no Windows: latência quantizada em múltiplos de ~15,6 ms.
        src=inspect.getsource(probe)
        self.assertIn('time.perf_counter()',src);self.assertNotIn('time.monotonic()',src)
        lab=Lab()
        try:
            lab.start();values=[probe('127.0.0.1',lab.port)[1] for _ in range(30)]
            ok=[v for v in values if v is not None]
            self.assertGreaterEqual(len(ok),25)
            # Relógio de ~15,6 ms produziria mediana 0 ou >=15 e poucos valores distintos.
            self.assertGreater(len(set(ok)),5)
            self.assertTrue(0<statistics.median(ok)<15)
        finally:lab.stop()
    def test_real_tcp_requires_manual_restore(self):
        lab=Lab()
        try:
            lab.start();t=dict(self.t,host='127.0.0.1',port=lab.port,lab=1)
            e=Engine(self.store)
            ok,ms,err=probe(t['host'],t['port']);self.assertTrue(ok);e.accept(t,ok,ms,err)
            lab.fail()
            for _ in range(5):
                ok,ms,err=probe(t['host'],t['port']);self.assertFalse(ok);e.accept(t,ok,ms,err)
            self.assertIsNone(lab.server)
            self.assertEqual(self.incidents()[0]['status'],'aberto')
            lab.start() # intervenção explícita do operador de teste
            for _ in range(2):
                ok,ms,err=probe(t['host'],t['port']);self.assertTrue(ok);e.accept(t,ok,ms,err)
            self.assertEqual(self.incidents()[0]['status'],'restabelecido')
        finally:lab.stop()

if __name__=='__main__':unittest.main()
