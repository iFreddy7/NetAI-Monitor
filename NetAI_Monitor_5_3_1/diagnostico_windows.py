"""Diagnóstico e coleta de evidências na máquina Windows que executa o pacote.
Não executa em Linux. Não modifica adaptadores, firewall, DNS ou redes Wi-Fi.
"""
import csv
import hashlib
import importlib
import json
import os
import platform
import socket
import subprocess
import sys
import time
sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parent))
from netai.core import APP_VERSION
import traceback
import zipfile
from datetime import datetime,timezone
from pathlib import Path


def require_windows():
    if sys.platform!='win32' or os.name!='nt':
        raise RuntimeError('Windows nativo necessário. Nenhum teste Windows foi executado neste sistema.')


def command(args,cwd,log,timeout=180):
    try:
        result=subprocess.run(args,cwd=cwd,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,
                              timeout=timeout,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
        log.write_bytes(result.stdout)
        return {'status':'aprovado' if result.returncode==0 else 'falhou','exit_code':result.returncode,'log':log.name}
    except Exception:
        log.write_text(traceback.format_exc(),encoding='utf-8')
        return {'status':'falhou','log':log.name,'reason':'Erro ou tempo limite; consulte o log.'}


def main():
    require_windows()
    root=Path(__file__).resolve().parent
    folder=Path.home()/'NetAI_Monitor_Deteccao'/'Diagnosticos'
    folder.mkdir(parents=True,exist_ok=True)
    out=folder/('Windows_'+datetime.now().strftime('%Y%m%d_%H%M%S_%f'));out.mkdir()
    report={'started_utc':datetime.now(timezone.utc).isoformat(),'app_version':APP_VERSION,
            'environment':{'system':platform.system(),'release':platform.release(),'version':platform.version(),
                           'python':platform.python_version(),'bits':platform.architecture()[0],'platform':sys.platform},
            'checks':{},'limits':['Resultados pertencem exclusivamente à máquina que executou este diagnóstico.',
                                 'Loopback é laboratório real local, não validação de falhas de produção.',
                                 'Ausência de TCP externo não comprova a causa da falha.']}
    issues=[]
    print('Diagnóstico Windows. A janela de teste abrirá; aguarde sem clicar nela.',flush=True)
    print('Pasta:',out,flush=True)
    try:
        dependencies={}
        for name in ('tkinter','sqlite3','numpy','sklearn'):
            try:
                module=importlib.import_module(name)
                dependencies[name]={'status':'disponivel','version':getattr(module,'__version__',getattr(module,'sqlite_version',None))}
            except Exception:
                dependencies[name]={'status':'falhou','error':traceback.format_exc()}
                issues.append('Dependência indisponível: '+name+'; execute PREPARAR_WINDOWS.bat.')
        report['dependencies']=dependencies
        if not issues:
            report['checks']['suite']=command([sys.executable,'-m','unittest','discover','-s','tests','-v'],root,out/'testes.txt')
            report['checks']['laboratorio']=command([sys.executable,'experimento_local.py','--output',str(out/'laboratorio')],root,out/'laboratorio_log.txt')
            report['checks']['interface']=command([sys.executable,'windows_ui_check.py','--output',str(out/'interface')],root,out/'interface_log.txt',timeout=75)
            for name,result in report['checks'].items():
                if result['status']!='aprovado':issues.append('Falha no teste '+name+'; consulte '+result['log'])
        else:
            report['checks']['suite']={'status':'nao_executado','reason':'Dependências ausentes; veja dependencies.'}
            report['checks']['laboratorio']={'status':'nao_executado','reason':'Dependências ausentes.'}
            report['checks']['interface']={'status':'nao_executado','reason':'Dependências ausentes.'}
        # Observação real de conectividade; sem rotulagem automática de causa.
        with (out/'conectividade_real.csv').open('w',newline='',encoding='utf-8-sig') as f:
            w=csv.writer(f);w.writerow(['utc','ip','port','ok','tcp_ms','error','origin'])
            failures=0
            for i in range(10):
                for ip in ('1.1.1.1','1.0.0.1'):
                    start=time.monotonic();ok=False;ms=None;err=''
                    try:
                        with socket.create_connection((ip,443),1.5):pass
                        ok=True;ms=round((time.monotonic()-start)*1000,3)
                    except OSError as exc:err=type(exc).__name__+': '+str(exc);failures+=1
                    w.writerow([datetime.now(timezone.utc).isoformat(),ip,443,int(ok),ms,err,'real_windows'])
                time.sleep(1)
        report['checks']['conectividade']={'status':'coletado','attempts':20,'without_response':failures,
                                            'limit':'Serviços de referência TCP/443; sem diagnóstico causal ou rótulos científicos.'}
        if failures:issues.append(str(failures)+' verificações TCP externas sem resposta; causa não determinada.')
    except Exception:
        issues.append('Erro inesperado no coletor. Consulte erro_coletor.txt.')
        (out/'erro_coletor.txt').write_text(traceback.format_exc(),encoding='utf-8')
    finally:
        report['finished_utc']=datetime.now(timezone.utc).isoformat()
        report['issues']=issues
        report['status']='concluido_com_ocorrencias' if issues else 'concluido_sem_falhas_nos_testes_executados'
        (out/'Resumo_Windows.json').write_text(json.dumps(report,indent=2,ensure_ascii=False),encoding='utf-8')
        lines=['RESULTADO DO DIAGNÓSTICO WINDOWS',report['status'],'']
        lines+=issues or ['Nenhuma falha nos testes executados. Isso não comprova ausência de todos os erros.']
        lines+=['','Revise o conteúdo e envie o ZIP RESULTADO_WINDOWS para análise e atualização documental.']
        (out/'LEIA_RESULTADO.txt').write_text('\n'.join(lines),encoding='utf-8')
        hashes={str(p.relative_to(root)):hashlib.sha256(p.read_bytes()).hexdigest() for p in list(root.glob('*.py'))+list((root/'netai').glob('*.py'))+list((root/'tests').glob('*.py'))}
        (out/'versoes_codigo.json').write_text(json.dumps(hashes,indent=2),encoding='utf-8')
        archive=folder/('RESULTADO_'+out.name+'.zip')
        with zipfile.ZipFile(archive,'w',zipfile.ZIP_DEFLATED) as z:
            for p in out.rglob('*'):
                if p.is_file() and not p.name.endswith(('-wal','-shm')):z.write(p,Path(out.name)/p.relative_to(out))
        print('\nEnvie este arquivo para análise:\n'+str(archive),flush=True)
        try:os.startfile(folder)
        except OSError:pass
    return 0 if not issues else 1

if __name__=='__main__':
    try:raise SystemExit(main())
    except RuntimeError as exc:print(str(exc),file=sys.stderr);raise SystemExit(2)
