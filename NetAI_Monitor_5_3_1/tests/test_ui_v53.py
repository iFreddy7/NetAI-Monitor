"""Interface 5.3: textos da coluna Situação, faixa de situação geral e eventos (sem renderização)."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock,patch
from netai.core import Store
import netai_monitor as ui


class LabelTests(unittest.TestCase):
    def test_duration(self):
        self.assertEqual(ui.fmt_duration(42),'00:42');self.assertEqual(ui.fmt_duration(3725),'1:02:05')
    def test_ms(self):
        self.assertEqual(ui.fmt_ms(14.237),'14,2 ms');self.assertEqual(ui.fmt_ms(None),'—');self.assertEqual(ui.fmt_ms(250.4),'250 ms')
    def test_status_labels(self):
        self.assertEqual(ui.status_label('Respondendo'),'● Online')
        self.assertEqual(ui.status_label('Suspeita',2,False),'● Instável (2/3 falhas)')
        self.assertEqual(ui.status_label('Incidente',4,False,0,100,142),'● Fora do ar · 00:42')
        self.assertEqual(ui.status_label('Incidente',0,True,1),'● Recuperando (1/2)')
        self.assertEqual(ui.status_label('Aguardando'),'○ Aguardando')
    def test_overview(self):
        self.assertEqual(ui.overview([],False,0)[0],'idle')
        rows=[{'name':'A','status':'Respondendo','down_since':None},{'name':'B','status':'Respondendo','down_since':None}]
        self.assertEqual(ui.overview(rows,False,0)[0],'idle')
        kind,text=ui.overview(rows,True,0);self.assertEqual(kind,'ok');self.assertIn('2 de 2',text)
        rows[1]['status']='Suspeita';self.assertEqual(ui.overview(rows,True,0)[0],'warn')
        rows[1].update(status='Incidente',down_since=10);kind,text=ui.overview(rows,True,70)
        self.assertEqual(kind,'bad');self.assertIn('B (01:00)',text)
    def test_event_kind(self):
        self.assertEqual(ui.event_kind('X: FORA DO AR: incidente confirmado'),'bad')
        self.assertEqual(ui.event_kind('X: instável: falhou'),'warn')
        self.assertEqual(ui.event_kind('X: voltou a responder (online)'),'ok')


class RowTests(unittest.TestCase):
    def make(self,d):
        store=Store(Path(d)/'s.sqlite');store.add('Roteador','127.0.0.1',9999);t=store.targets()[0]
        p=[patch.object(ui,'Store',return_value=store),patch.object(ui.tk,'StringVar'),patch.object(ui.tk,'Text'),patch.object(ui,'ttk')]
        for x in p:x.start()
        self.addCleanup(lambda:[x.stop() for x in p])
        app=ui.App(MagicMock());self.addCleanup(app.lab.stop)
        return app,t
    def put(self,app,t,status,ms,ai=None):
        app.messages.put(('sample',t,{'status':status,'ai_alert':ai,'ai_error':None,'ai_score':None,'sample_id':1},ms))
    def test_row_has_seven_columns_and_friendly_text(self):
        with tempfile.TemporaryDirectory() as d:
            app,t=self.make(d)
            self.put(app,t,'Respondendo',14.237,ai=0);app.poll()
            v=app.tree.item.call_args.kwargs['values']
            self.assertEqual(len(v),7);self.assertEqual(v[2],'● Online');self.assertEqual(v[3],'✔ Normal')
            self.assertEqual(v[4],'14,2 ms');self.assertEqual(v[5],'100,0%')
    def test_failures_counted_and_availability(self):
        with tempfile.TemporaryDirectory() as d:
            app,t=self.make(d)
            self.put(app,t,'Respondendo',5.0);self.put(app,t,'Suspeita',None);self.put(app,t,'Suspeita',None);app.poll()
            v=app.tree.item.call_args.kwargs['values']
            self.assertEqual(v[2],'● Instável (2/3 falhas)');self.assertEqual(v[5],'33,3%')
            self.put(app,t,'Incidente',None);app.poll()
            self.assertIn(t['id'],app.down_since)
            self.assertTrue(app.tree.item.call_args.kwargs['values'][2].startswith('● Fora do ar'))
            self.put(app,t,'Incidente',4.0);app.poll()
            self.assertEqual(app.tree.item.call_args.kwargs['values'][2],'● Recuperando (1/2)')
            self.put(app,t,'Respondendo',4.0);app.poll()
            self.assertNotIn(t['id'],app.down_since)

if __name__=='__main__':unittest.main()


class GuidedTrainingTests(unittest.TestCase):
    def rows(self,spec):
        out=[];i=0
        for run,ok,n in spec:
            for _ in range(n):
                i+=1;out.append({'id':i,'target':'t','run':run,'epoch':float(i*3),'ok':ok,'latency_ms':10.0 if ok else None,'label':None,'origin':'real','rule_alert':0})
        return out
    def test_needs_300_normal(self):
        chosen,info=ui.select_training_rows(self.rows([('r',1,299)]));self.assertIsNone(chosen);self.assertEqual(info['normais'],299)
    def test_skips_isolated_failures_and_retransmissions(self):
        r=self.rows([('r',1,200),('r',0,1),('r',1,150)]);r[50]['latency_ms']=1012.0
        chosen,info=ui.select_training_rows(r)
        self.assertEqual(len(chosen),349);self.assertEqual(info['falhas_ignoradas'],1);self.assertEqual(info['lentas_ignoradas'],1)
        self.assertTrue(all(x['ok']==1 and x['latency_ms']<900 for x in chosen))
        self.assertEqual([x['id'] for x in chosen],sorted(x['id'] for x in chosen))
    def test_stops_at_incident_and_long_pause(self):
        r=self.rows([('a',1,400)]);r[100]['rule_alert']=1
        chosen,info=ui.select_training_rows(r);self.assertIsNone(chosen);self.assertEqual(info['normais'],299)
        r=self.rows([('a',1,420)]);r[100]['rule_alert']=1
        chosen,_=ui.select_training_rows(r);self.assertEqual(chosen[0]['id'],102);self.assertEqual(len(chosen),319)
        r=self.rows([('a',1,200),('b',1,200)])
        for x in r[200:]:x['epoch']+=4000
        self.assertIsNone(ui.select_training_rows(r)[0])
        r=self.rows([('a',1,200),('b',1,200)]);self.assertEqual(len(ui.select_training_rows(r)[0]),400)
    def test_caps_size_and_ranges(self):
        r=self.rows([('a',1,12000)]);self.assertEqual(len(ui.select_training_rows(r)[0]),ui.MAX_NORMAL)
        r=self.rows([('a',1,5),('a',0,1),('a',1,3)]);chosen,_=ui.select_training_rows(r,min_len=1)
        self.assertEqual(ui.contiguous_id_ranges(chosen,r),[(1,5),(7,9)])

    def test_guided_training_end_to_end(self):
        from netai.core import Engine
        from netai.ml import Detector
        with tempfile.TemporaryDirectory() as d:
            store=Store(Path(d)/'s.sqlite');store.add('Roteador','127.0.0.1',9999);t=store.targets()[0]
            e=Engine(store)
            for i in range(330):e.accept(t,True,2.0+(i%7)*0.13,epoch=1000+i*3)
            e.finish()
            p=[patch.object(ui,'Store',return_value=store),patch.object(ui.tk,'StringVar'),patch.object(ui.tk,'Text'),patch.object(ui,'ttk'),
               patch.object(ui.messagebox,'askyesno',return_value=True)]
            for x in p:x.start()
            try:
                app=ui.App(MagicMock());app.model_dir=Path(d)/'models'
                app.tree.selection.return_value=(t['id'],)
                app.train()
                import time
                for _ in range(100):
                    if (app.model_dir/(t['id']+'.json')).exists() and not app.messages.empty():break
                    time.sleep(0.05)
                msg=app.messages.get(timeout=5)
                self.assertEqual(msg[0],'info',msg)
                det=Detector.load(app.model_dir/(t['id']+'.json'),t)
                self.assertEqual(len(det.profile['normal_vectors']),330)
                with store.connect() as c:
                    self.assertEqual(c.execute("SELECT COUNT(*) FROM samples WHERE label=0").fetchone()[0],330)
                app.lab.stop()
            finally:
                for x in p:x.stop()
