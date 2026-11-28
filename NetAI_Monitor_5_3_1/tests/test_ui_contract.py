"""Contratos de callbacks sem renderização; não substituem teste gráfico Windows."""
import queue
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock,patch
from netai.core import Store
import netai_monitor as ui

class UIContractTests(unittest.TestCase):
    def test_construction_and_result_queue(self):
        with tempfile.TemporaryDirectory() as d:
            store=Store(Path(d)/'s.sqlite');store.add('T','127.0.0.1',9999);t=store.targets()[0]
            with patch.object(ui,'Store',return_value=store),patch.object(ui.tk,'StringVar'),patch.object(ui.tk,'Text'),patch.object(ui,'ttk'):
                app=ui.App(MagicMock())
                app.messages.put(('sample',t,{'status':'Respondendo','ai_alert':1,'ai_error':None,'ai_score':-.1,'sample_id':1},1.0))
                app.poll()
                self.assertEqual(app.last[t['id']],'Respondendo')
                self.assertEqual(app.last_ai[t['id']],'ANOMALIA')
                values=app.tree.item.call_args.kwargs['values']
                self.assertEqual(values[3],ui.AI_LABEL['ANOMALIA'])
                app.lab.stop()
    def test_training_busy_blocks_start(self):
        app=ui.App.__new__(ui.App);app.busy=True;app.thread=None
        # Não deve tocar em Tk ou iniciar worker durante treino.
        self.assertIsNone(app.start())
