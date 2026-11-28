"""Teste gráfico real, somente em Windows, com banco isolado do usuário."""
import argparse
import json
import sys
import time
import traceback
from pathlib import Path


def run(output):
    if sys.platform!='win32':
        raise RuntimeError('Este teste exige Windows nativo; não foi executado.')
    import tkinter as tk
    import netai_monitor as ui
    output=Path(output);output.mkdir(parents=True,exist_ok=True)
    ui.APP_DIR=output/'dados_isolados';ui.APP_DIR.mkdir(exist_ok=True)
    root=tk.Tk();app=ui.App(root)
    errors=[];stages=[];state={'stage':0,'deadline':time.monotonic()+50}
    # Erros gráficos são evidência de falha e não ficam escondidos em messagebox.
    ui.messagebox.showerror=lambda title,msg:errors.append({'title':title,'message':str(msg)})
    root.report_callback_exception=lambda typ,val,tb:errors.append({'message':''.join(traceback.format_exception(typ,val,tb))})
    def mark(name):stages.append({'stage':name,'time':time.time()})
    def tick():
        try:
            if time.monotonic()>state['deadline']:
                raise TimeoutError('A interface não completou o fluxo em 50 segundos.')
            stage=state['stage']
            if stage==0:
                app.prepare_lab()
                if not app.lab_id:raise AssertionError('Laboratório não foi criado na interface.')
                app.interval.set('1');app.start();mark('janela_e_monitor_iniciados');state['stage']=1
            elif stage==1 and app.last.get(app.lab_id)=='Respondendo':
                mark('tcp_responde_pela_interface');app.fail_lab();state['stage']=2
            elif stage==2 and app.last.get(app.lab_id)=='Incidente':
                mark('incidente_visivel');state['hold_until']=time.monotonic()+2;state['stage']=3
            elif stage==3 and time.monotonic()>=state['hold_until']:
                if app.lab.server is not None:raise AssertionError('Serviço voltou sem intervenção explícita.')
                mark('sem_reparo_automatico');app.restore_lab();state['stage']=4
            elif stage==4 and app.last.get(app.lab_id)=='Respondendo':
                mark('restabelecimento_visivel');app.stop();state['stage']=5
            elif stage==5 and not app.running():
                values=app.tree.item(app.lab_id)['values']
                if len(values)!=7 or values[3]!=ui.AI_LABEL['Sem modelo']:raise AssertionError('Tabela não distingue ausência de IA.')
                app.tree.selection_set(app.lab_id);app.chart();root.update_idletasks()
                mark('grafico_aberto');app.store.export(output/'evidencias_ui')
                mark('evidencias_exportadas');state['stage']=6;root.destroy();return
        except Exception:
            errors.append({'message':traceback.format_exc()});app.stop()
            state['stage']=-1
            # Dar tempo para o worker encerrar antes de destruir widgets.
            def end():
                if app.running():root.after(100,end)
                else:root.destroy()
            end();return
        root.after(100,tick)
    root.after(200,tick)
    try:root.mainloop()
    finally:
        app.stop_event.set()
        if app.thread:app.thread.join(timeout=5)
        app.lab.stop()
    result={'platform':sys.platform,'status':'aprovado' if state['stage']==6 and not errors else 'falhou',
            'stages':stages,'errors':errors,'scope':'Janela Tkinter, regra, falha TCP, ausência de reparo, restabelecimento, gráfico e exportação; IA sem perfil.'}
    (output/'resultado_ui.json').write_text(json.dumps(result,indent=2,ensure_ascii=False),encoding='utf-8')
    return result

if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--output',required=True);args=parser.parse_args()
    r=run(args.output);print(json.dumps(r,ensure_ascii=False));raise SystemExit(0 if r['status']=='aprovado' else 1)
