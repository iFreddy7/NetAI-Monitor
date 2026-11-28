"""Contratos da interface 5.2 (cartões, histórico ao vivo e cores por estado), sem renderização."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock,patch
from netai.core import Store
import netai_monitor as ui


class UIv52Tests(unittest.TestCase):
    def make(self,d):
        store=Store(Path(d)/'s.sqlite');store.add('T','127.0.0.1',9999);t=store.targets()[0]
        p=[patch.object(ui,'Store',return_value=store),patch.object(ui.tk,'StringVar'),patch.object(ui.tk,'Text'),patch.object(ui,'ttk')]
        for x in p:x.start()
        self.addCleanup(lambda:[x.stop() for x in p])
        app=ui.App(MagicMock());self.addCleanup(app.lab.stop)
        return app,t
    def sample(self,app,t,status,ms,ai=None):
        app.messages.put(('sample',t,{'status':status,'ai_alert':ai,'ai_error':None,'ai_score':None,'sample_id':1},ms))
    def test_history_and_tags(self):
        with tempfile.TemporaryDirectory() as d:
            app,t=self.make(d)
            self.sample(app,t,'Respondendo',1.5);self.sample(app,t,'Suspeita',None);app.poll()
            self.assertEqual(list(app.history[t['id']]),[(True,1.5),(False,None)])
            self.assertEqual(app.tree.item.call_args.kwargs['tags'],('Suspeita',))
    def test_history_is_bounded(self):
        with tempfile.TemporaryDirectory() as d:
            app,t=self.make(d)
            for i in range(ui.HISTORY+30):self.sample(app,t,'Respondendo',1.0)
            app.poll();self.assertEqual(len(app.history[t['id']]),ui.HISTORY)
    def test_cards_count_states_and_ai(self):
        with tempfile.TemporaryDirectory() as d:
            app,t=self.make(d)
            self.sample(app,t,'Incidente',None,ai=1);app.poll()
            app.cards['Incidente'].set.assert_called_with('1')
            app.cards['IA'].set.assert_called_with('1')
    def test_chart_absent_is_safe(self):
        app=ui.App.__new__(ui.App);app.canvas=None
        self.assertIsNone(app._draw_live())

if __name__=='__main__':unittest.main()
