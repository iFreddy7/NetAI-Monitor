"""Abertura com registro de falhas, inclusive quando pythonw oculta o console."""
import os
import sys
import traceback
from datetime import datetime
from pathlib import Path


def main():
    root_dir=Path(__file__).resolve().parent
    os.chdir(root_dir)
    try:
        import tkinter as tk
        from netai_monitor import App
        root=tk.Tk()
        def report_error(exc_type,value,tb):
            write_error(''.join(traceback.format_exception(exc_type,value,tb)))
        root.report_callback_exception=report_error
        App(root)
        root.mainloop()
        return 0
    except Exception:
        write_error(traceback.format_exc())
        return 1


def write_error(detail):
    folder=Path.home()/'NetAI_Monitor_Deteccao'/'erros'
    folder.mkdir(parents=True,exist_ok=True)
    log=folder/('erro_'+datetime.now().strftime('%Y%m%d_%H%M%S_%f')+'.txt')
    log.write_text(detail,encoding='utf-8')
    message='O NetAI encontrou um erro. Envie este arquivo para análise:\n'+str(log)
    if sys.platform=='win32':
        import ctypes
        ctypes.windll.user32.MessageBoxW(None,message,'NetAI Monitor - erro registrado',0x10)
    else:
        print(message,file=sys.stderr)

if __name__=='__main__':
    raise SystemExit(main())
