import queue
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import MagicMock,patch
import diagnostico_windows as diag
import windows_ui_check as check_ui
import iniciar_app
import netai_monitor as ui

class DiagnosticContractTests(unittest.TestCase):
    def test_reject_non_windows_diagnostic(self):
        with patch.object(diag.sys,'platform','linux'):
            with self.assertRaisesRegex(RuntimeError,'Nenhum teste Windows'):diag.require_windows()
    def test_reject_non_windows_graphical_test(self):
        with tempfile.TemporaryDirectory() as d,patch.object(check_ui.sys,'platform','linux'):
            with self.assertRaisesRegex(RuntimeError,'Windows nativo'):check_ui.run(Path(d)/'nao_criar')
            self.assertFalse((Path(d)/'nao_criar').exists())
    def make_app(self):
        app=ui.App.__new__(ui.App);app.busy=False;app.thread=None
        app.interval=MagicMock();app.interval.get.return_value='1'
        app.store=MagicMock();app.store.targets.return_value=[{'id':'t','host':'127.0.0.1','port':9999,'lab':0}]
        app.stop_event=threading.Event();app.messages=queue.Queue();app.model_dir=Path('/unused')
        app.status=MagicMock();app.logline=MagicMock()
        return app
    def test_engine_initialization_error_is_reported(self):
        app=self.make_app()
        with patch.object(ui,'Engine',side_effect=OSError('banco sem acesso')):
            app.start();app.thread.join(timeout=3)
        messages=[]
        while not app.messages.empty():messages.append(app.messages.get())
        self.assertIn(('error','banco sem acesso'),messages)
        self.assertIn(('stopped',),messages)
    def test_finish_error_still_stops(self):
        app=self.make_app();engine=MagicMock();engine.finish.side_effect=OSError('erro ao gravar')
        def probe(*args):app.stop_event.set();return True,1,None
        with patch.object(ui,'Engine',return_value=engine),patch.object(ui,'probe',side_effect=probe):
            app.start();app.thread.join(timeout=3)
        messages=[]
        while not app.messages.empty():messages.append(app.messages.get())
        self.assertIn(('stopped',),messages)
        self.assertTrue(any(m[0]=='error' and 'encerrar sessão' in m[1] for m in messages))
    def test_launcher_records_errors(self):
        with tempfile.TemporaryDirectory() as d,patch.object(iniciar_app.Path,'home',return_value=Path(d)),patch.object(iniciar_app.sys,'platform','linux'):
            iniciar_app.write_error('falha de inicialização de teste')
            logs=list((Path(d)/'NetAI_Monitor_Deteccao/erros').glob('*.txt'))
            self.assertEqual(len(logs),1)
            self.assertIn('falha de inicialização',logs[0].read_text(encoding='utf-8'))
