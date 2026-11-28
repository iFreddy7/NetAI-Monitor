"""NetAI Monitor 5.3 | Interface desktop (Tkinter/ttk).

A lógica de detecção, laboratório, IA e exportação é a mesma da versão 5.1.
A 5.3 torna a interface mais intuitiva: faixa de situação geral no topo, linguagem
simples na tabela (Online / Instável / Fora do ar · tempo / Recuperando), coluna de
disponibilidade, eventos recentes coloridos ao lado do gráfico, dicas ao passar o mouse,
menu de botão direito, clique duplo para o gráfico detalhado e atalhos F5/F6.
Os estados internos ('Respondendo', 'Suspeita', 'Incidente') e os nomes de métodos usados
pelos testes e pelo diagnóstico Windows foram preservados.
"""
import csv
import json
import os
import queue
import threading
import time
import tkinter as tk
from collections import deque
from datetime import datetime
from pathlib import Path
from tkinter import ttk, messagebox, filedialog
from netai.core import Store, Engine, probe
from netai.lab import Lab
from netai.ml import evaluate, Detector

APP_DIR=Path.home()/'NetAI_Monitor_Deteccao'
APP_DIR.mkdir(exist_ok=True)
VERSION='5.3.1'
FAILURES_TO_INCIDENT=3
GOOD_TO_RECOVER=2

# Paleta da interface
C={'bg':'#f3f5f8','panel':'#ffffff','ink':'#1b2733','muted':'#5f6b7a','line':'#dde3ea','soft':'#eef1f5',
   'head':'#0f2a3d','head_ink':'#ffffff','head_muted':'#a9bccb','accent':'#1f6fb2','accent_dark':'#185a91',
   'ok':'#1e8e5a','ok_bg':'#e3f4ea','warn':'#a5680f','warn_bg':'#fdf1dc',
   'bad':'#c53030','bad_bg':'#fde3e3','ai':'#6b46c1','ai_bg':'#ede7fa'}
FONT='Segoe UI'
HISTORY=90

# Rótulos exibidos (os estados internos continuam os da Engine)
AI_LABEL={'Sem modelo':'— não treinada','ANOMALIA':'⚠ Fora do padrão','Padrão compatível':'✔ Normal','Erro de IA':'✖ Erro na IA'}


def fmt_duration(seconds):
    seconds=max(0,int(seconds))
    h,rest=divmod(seconds,3600);m,s=divmod(rest,60)
    return f'{h:d}:{m:02d}:{s:02d}' if h else f'{m:02d}:{s:02d}'


def fmt_ms(ms):
    if ms is None:return '—'
    return (f'{ms:.1f}' if ms<100 else f'{ms:.0f}').replace('.',',')+' ms'


def status_label(status,fails=0,ok=True,good=0,down_since=None,now=None):
    """Texto da coluna Situação a partir do estado interno da Engine."""
    if status=='Respondendo':return '● Online'
    if status=='Suspeita':return f'● Instável ({fails}/{FAILURES_TO_INCIDENT} falhas)'
    if status=='Incidente':
        if ok:return f'● Recuperando ({good}/{GOOD_TO_RECOVER})'
        if down_since is not None and now is not None:return f'● Fora do ar · {fmt_duration(now-down_since)}'
        return '● Fora do ar'
    return '○ Aguardando'


def overview(rows,running,now):
    """Faixa de situação geral: devolve (tipo, texto). rows = [{'name','status','down_since'}]."""
    if not rows:
        return 'idle','Nenhum equipamento cadastrado. Clique em “+ Adicionar equipamento” ou prepare o laboratório.'
    n=len(rows)
    if not running:
        return 'idle',f'Monitoramento parado · {n} equipamento(s) cadastrado(s). Clique em ▶ Iniciar (F5) para começar.'
    bad=[r for r in rows if r['status']=='Incidente']
    warn=[r for r in rows if r['status']=='Suspeita']
    if bad:
        names=', '.join(r['name']+(f' ({fmt_duration(now-r["down_since"])})' if r.get('down_since') else '') for r in bad)
        return 'bad',f'✖ Fora do ar: {names}'
    if warn:
        return 'warn','⚠ Instabilidade em: '+', '.join(r['name'] for r in warn)+f' · {FAILURES_TO_INCIDENT} falhas seguidas confirmam o incidente'
    if all(r['status']=='Respondendo' for r in rows):
        return 'ok',f'✔ Tudo funcionando · {n} de {n} equipamento(s) respondendo'
    return 'idle','Aguardando a primeira coleta de cada equipamento…'


def event_kind(text):
    t=text.lower()
    if any(k in t for k in ('fora do ar','erro','falha tcp real','incidente')):return 'bad'
    if any(k in t for k in ('instável','instavel','suspeita','fora do padrão')):return 'warn'
    if any(k in t for k in ('online','restabelec','normal','preparado','iniciado','carregado')):return 'ok'
    return 'info'


MIN_NORMAL=300
MAX_NORMAL=10000
TRAIN_FIELDS=['id','target','run','epoch','ok','latency_ms','label','origin','rule_alert']


RETRANSMIT_MS=900  # >= ~1 s: retransmissão de SYN do TCP (pacote perdido), não é comportamento normal
SESSION_GAP_S=1800


def select_training_rows(rows,min_len=MIN_NORMAL,max_len=MAX_NORMAL,slow_ms=RETRANSMIT_MS,session_gap=SESSION_GAP_S):
    """Escolhe o perfil normal mais recente de um equipamento, andando do fim para o começo.
    Usa conexões bem-sucedidas, fora de incidente e abaixo de slow_ms; ignora timeouts isolados e
    retransmissões; para no último incidente ou numa pausa maior que session_gap.
    Devolve (linhas_escolhidas_em_ordem, resumo)."""
    chosen=[];skipped_fail=skipped_slow=0;prev=None
    for r in reversed(rows):
        if prev is not None and float(prev['epoch'])-float(r['epoch'])>session_gap:break
        if int(r['rule_alert'] or 0)==1:break
        prev=r
        if int(r['ok'])!=1 or r['latency_ms'] is None:skipped_fail+=1;continue
        if float(r['latency_ms'])>=slow_ms:skipped_slow+=1;continue
        chosen.append(r)
        if len(chosen)>=max_len:break
    chosen.reverse()
    info={'normais':len(chosen),'falhas_ignoradas':skipped_fail,'lentas_ignoradas':skipped_slow,
          'avaliadas':len(chosen)+skipped_fail+skipped_slow,'suficiente':len(chosen)>=min_len}
    return (chosen if len(chosen)>=min_len else None),info


def contiguous_id_ranges(chosen,rows):
    """Faixas de IDs consecutivos (na ordem do equipamento) das linhas escolhidas, para rotular."""
    pos={r['id']:i for i,r in enumerate(rows)};ranges=[]
    for r in chosen:
        i=pos[r['id']]
        if ranges and ranges[-1][2]==i-1:ranges[-1][1]=r['id'];ranges[-1][2]=i
        else:ranges.append([r['id'],r['id'],i])
    return [(a,b) for a,b,_ in ranges]


def write_training_csv(path,rows):
    with Path(path).open('w',newline='',encoding='utf-8') as f:
        w=csv.writer(f);w.writerow(TRAIN_FIELDS)
        for r in rows:
            w.writerow([r['id'],r['target'],r['run'],repr(float(r['epoch'])),int(r['ok']),r['latency_ms'],0,r['origin'],int(r['rule_alert'] or 0)])


class Tooltip:
    """Dica que aparece ao passar o mouse sobre um widget."""
    def __init__(self,widget,text):
        self.widget,self.text,self.tip,self.job=widget,text,None,None
        widget.bind('<Enter>',self._schedule,add='+');widget.bind('<Leave>',self.hide,add='+');widget.bind('<ButtonPress>',self.hide,add='+')
    def _schedule(self,_=None):
        self.job=self.widget.after(450,self.show)
    def show(self):
        if self.tip is not None:return
        x=self.widget.winfo_rootx()+8;y=self.widget.winfo_rooty()+self.widget.winfo_height()+6
        self.tip=tk.Toplevel(self.widget);self.tip.wm_overrideredirect(True);self.tip.wm_geometry(f'+{x}+{y}')
        tk.Label(self.tip,text=self.text,bg=C['ink'],fg='#ffffff',font=(FONT,9),padx=10,pady=6,wraplength=300,justify='left').pack()
    def hide(self,_=None):
        if self.job is not None:
            try:self.widget.after_cancel(self.job)
            except Exception:pass
            self.job=None
        if self.tip is not None:self.tip.destroy();self.tip=None


class App:
    def __init__(self, root):
        self.root=root
        root.title(f'NetAI Monitor {VERSION} | Monitoramento de conectividade com IA')
        root.geometry('1280x820')
        root.minsize(1000,640)
        self.store=Store(APP_DIR/'monitor.sqlite')
        self.lab=Lab()
        self.messages=queue.Queue()
        self.stop_event=threading.Event()
        self.thread=None
        self.lab_id=None
        self.last={}
        self.last_ai={}
        self.history={}
        self.fails={};self.goods={};self.down_since={};self.stats={};self.names={}
        self.started_at=None
        self.busy=False
        self.canvas=None
        self._tick=0
        self.model_dir=APP_DIR/'models'
        self.interval=tk.StringVar(value='3')
        self.status=tk.StringVar(value='Pronto.')
        self.summary=tk.StringVar(value='')
        self.auto=tk.StringVar(value='O NetAI só detecta e registra. Ele nunca altera a rede nem religa serviços.')
        self.state_text=tk.StringVar(value='PARADO')
        self.clock=tk.StringVar(value='')
        self.banner=tk.StringVar(value='')
        self.cards={k:tk.StringVar(value='0') for k in ('Respondendo','Suspeita','Incidente','IA')}
        self.detail=tk.StringVar(value='Selecione um equipamento na tabela para ver a latência dele.')
        self._style()
        self._header()
        self._banner()
        self._toolbar()
        self._cards()
        # Rodapé primeiro (side='bottom'): assim as abas de botões nunca saem da tela.
        ttk.Label(root,textvariable=self.status,style='Status.TLabel',anchor='w').pack(fill='x',side='bottom')
        self._tabs()
        self._main()
        self.refresh()
        self._update_banner()
        root.bind('<F5>',lambda e:self.start());root.bind('<F6>',lambda e:self.stop())
        root.after(150,self.poll)
        root.after_idle(self._build_chart)
        root.protocol('WM_DELETE_WINDOW',self.close)

    # ---------- construção visual ----------
    def _style(self):
        s=ttk.Style(self.root)
        try:s.theme_use('clam')
        except Exception:pass
        try:self.root.configure(bg=C['bg'])
        except Exception:pass
        s.configure('.',font=(FONT,10),background=C['bg'],foreground=C['ink'])
        s.configure('TFrame',background=C['bg'])
        s.configure('Head.TFrame',background=C['head'])
        s.configure('HeadTitle.TLabel',background=C['head'],foreground=C['head_ink'],font=(FONT,19,'bold'))
        s.configure('HeadSub.TLabel',background=C['head'],foreground=C['head_muted'],font=(FONT,10))
        s.configure('HeadClock.TLabel',background=C['head'],foreground=C['head_ink'],font=(FONT,10))
        s.configure('Badge.TLabel',background=C['accent'],foreground='#ffffff',font=(FONT,9,'bold'),padding=(8,3))
        for kind,bg,fg in (('Idle',C['soft'],C['muted']),('Ok',C['ok_bg'],C['ok']),('Warn',C['warn_bg'],C['warn']),('Bad',C['bad_bg'],C['bad'])):
            s.configure(f'Banner{kind}.TLabel',background=bg,foreground=fg,font=(FONT,11,'bold'),padding=(20,10))
        s.configure('Card.TFrame',background=C['panel'],relief='solid',borderwidth=1)
        s.configure('Panel.TFrame',background=C['panel'])
        s.configure('Panel.TLabel',background=C['panel'],foreground=C['ink'])
        s.configure('PanelMuted.TLabel',background=C['panel'],foreground=C['muted'],font=(FONT,9))
        s.configure('PanelTitle.TLabel',background=C['panel'],foreground=C['ink'],font=(FONT,11,'bold'))
        for name,color in (('Respondendo',C['ok']),('Suspeita',C['warn']),('Incidente',C['bad']),('IA',C['ai'])):
            s.configure(name+'.Num.TLabel',background=C['panel'],foreground=color,font=(FONT,24,'bold'))
            s.configure(name+'.Bar.TFrame',background=color)
        s.configure('CardCap.TLabel',background=C['panel'],foreground=C['ink'],font=(FONT,10,'bold'))
        s.configure('CardHint.TLabel',background=C['panel'],foreground=C['muted'],font=(FONT,8))
        s.configure('Accent.TButton',background=C['accent'],foreground='#ffffff',font=(FONT,10,'bold'),padding=(16,6))
        s.map('Accent.TButton',background=[('active',C['accent_dark']),('disabled',C['line'])])
        s.configure('TButton',padding=(10,5))
        s.configure('Danger.TButton',foreground=C['bad'],padding=(10,5))
        s.configure('State.TLabel',font=(FONT,9,'bold'),padding=(10,4),background=C['soft'],foreground=C['muted'])
        s.configure('Run.State.TLabel',background=C['ok_bg'],foreground=C['ok'])
        s.configure('Status.TLabel',background=C['line'],foreground=C['muted'],padding=(20,5),font=(FONT,9))
        s.configure('Treeview',rowheight=30,font=(FONT,10),background=C['panel'],fieldbackground=C['panel'])
        s.configure('Treeview.Heading',font=(FONT,10,'bold'),background=C['soft'],foreground=C['ink'])
        s.map('Treeview',background=[('selected','#cfe2f5')],foreground=[('selected',C['ink'])])
        s.configure('TNotebook',background=C['bg'],borderwidth=0)
        s.configure('TNotebook.Tab',padding=(14,6),font=(FONT,10))
        s.configure('Hint.TLabel',foreground=C['muted'],font=(FONT,9),background=C['panel'])

    def _btn(self,parent,text,command,tip,style=None):
        b=ttk.Button(parent,text=text,command=command,style=style) if style else ttk.Button(parent,text=text,command=command)
        Tooltip(b,tip)
        return b

    def _header(self):
        h=ttk.Frame(self.root,style='Head.TFrame');h.pack(fill='x')
        left=ttk.Frame(h,style='Head.TFrame');left.pack(side='left',padx=20,pady=12)
        ttk.Label(left,text='NetAI Monitor',style='HeadTitle.TLabel').pack(anchor='w')
        ttk.Label(left,text='Verifica a conexão TCP dos seus equipamentos a cada poucos segundos e avisa quando algo sai do normal',
                  style='HeadSub.TLabel').pack(anchor='w')
        ttk.Label(h,text='v'+VERSION,style='Badge.TLabel').pack(side='right',padx=(8,20))
        ttk.Label(h,textvariable=self.clock,style='HeadClock.TLabel').pack(side='right')

    def _banner(self):
        self.banner_label=ttk.Label(self.root,textvariable=self.banner,style='BannerIdle.TLabel',anchor='w')
        self.banner_label.pack(fill='x')

    def _toolbar(self):
        bar=ttk.Frame(self.root);bar.pack(fill='x',padx=20,pady=(12,6))
        ttk.Label(bar,text='Verificar a cada').pack(side='left')
        spin=ttk.Spinbox(bar,from_=1,to=60,increment=1,textvariable=self.interval,width=4)
        spin.pack(side='left',padx=6);Tooltip(spin,'Intervalo entre verificações, de 1 a 60 segundos. Com 3 s, uma queda é confirmada em cerca de 6 a 9 s.')
        ttk.Label(bar,text='segundos').pack(side='left',padx=(0,14))
        self._btn(bar,'▶  Iniciar',self.start,'Começa a verificar todos os equipamentos (atalho: F5).','Accent.TButton').pack(side='left',padx=3)
        self._btn(bar,'■  Parar',self.stop,'Para a verificação. O histórico fica salvo (atalho: F6).').pack(side='left',padx=3)
        self.state_label=ttk.Label(bar,textvariable=self.state_text,style='State.TLabel')
        self.state_label.pack(side='left',padx=12)
        self._btn(bar,'Exportar tudo',self.export,'Salva CSVs, uma cópia do banco e as métricas em uma pasta, para análise ou para o TCC.').pack(side='right')

    def _cards(self):
        row=ttk.Frame(self.root);row.pack(fill='x',padx=20,pady=6)
        info={'Respondendo':('Online','respondendo normalmente'),
              'Suspeita':('Instáveis','falharam, aguardando confirmação'),
              'Incidente':('Fora do ar','incidente confirmado'),
              'IA':('Fora do padrão','segundo a IA (se treinada)')}
        for i,key in enumerate(('Respondendo','Suspeita','Incidente','IA')):
            card=ttk.Frame(row,style='Card.TFrame');card.grid(row=0,column=i,sticky='nsew',padx=(0 if i==0 else 10,0))
            row.columnconfigure(i,weight=1)
            ttk.Frame(card,style=key+'.Bar.TFrame',height=4).pack(fill='x')
            line=ttk.Frame(card,style='Panel.TFrame');line.pack(fill='x',padx=14,pady=(8,10))
            ttk.Label(line,textvariable=self.cards[key],style=key+'.Num.TLabel').pack(side='left')
            txt=ttk.Frame(line,style='Panel.TFrame');txt.pack(side='left',padx=12)
            ttk.Label(txt,text=info[key][0],style='CardCap.TLabel').pack(anchor='w')
            ttk.Label(txt,text=info[key][1],style='CardHint.TLabel').pack(anchor='w')

    def _main(self):
        main=ttk.Frame(self.root);main.pack(fill='both',expand=True,padx=20,pady=8)
        main.columnconfigure(0,weight=3);main.columnconfigure(1,weight=2);main.rowconfigure(0,weight=1)
        left=ttk.Frame(main,style='Panel.TFrame');left.grid(row=0,column=0,sticky='nsew',padx=(0,10))
        top=ttk.Frame(left,style='Panel.TFrame');top.pack(fill='x',padx=12,pady=(10,4))
        ttk.Label(top,text='Equipamentos',style='PanelTitle.TLabel').pack(side='left')
        ttk.Label(top,text='clique duplo: gráfico detalhado · botão direito: mais opções',style='PanelMuted.TLabel').pack(side='right')
        cols=[('nome','Equipamento',170,'w'),('ip','Endereço',140,'w'),('status','Situação',190,'w'),('ia','IA',130,'w'),
              ('ms','Latência',85,'e'),('disp','Disponibilidade',110,'e'),('hora','Atualizado',85,'center')]
        self.tree=ttk.Treeview(left,columns=[c[0] for c in cols],show='headings',height=8,selectmode='browse')
        for col,title,w,anchor in cols:
            self.tree.heading(col,text=title);self.tree.column(col,width=w,anchor=anchor,stretch=col in ('nome','status'))
        self.tree.tag_configure('Respondendo',foreground=C['ok'])
        self.tree.tag_configure('Suspeita',background=C['warn_bg'],foreground=C['warn'])
        self.tree.tag_configure('Incidente',background=C['bad_bg'],foreground=C['bad'])
        self.tree.tag_configure('Aguardando',foreground=C['muted'])
        self.tree.pack(fill='both',expand=True,padx=12,pady=(0,12))
        self.tree.bind('<<TreeviewSelect>>',lambda e:self._draw_live())
        self.tree.bind('<Double-1>',lambda e:self.chart())
        self.tree.bind('<Button-3>',self._context_menu)
        right=ttk.Frame(main,style='Panel.TFrame');right.grid(row=0,column=1,sticky='nsew')
        ttk.Label(right,text='Latência ao vivo',style='PanelTitle.TLabel').pack(anchor='w',padx=12,pady=(10,0))
        ttk.Label(right,textvariable=self.detail,style='PanelMuted.TLabel',wraplength=440).pack(anchor='w',padx=12,pady=(2,4))
        self.chart_host=ttk.Frame(right,style='Panel.TFrame');self.chart_host.pack(fill='both',expand=True,padx=12)
        ttk.Label(right,text='Eventos recentes',style='PanelTitle.TLabel').pack(anchor='w',padx=12,pady=(8,2))
        self.log=tk.Text(right,height=7,wrap='word',state='disabled',font=(FONT,9),relief='flat',bg=C['panel'],
                         padx=4,pady=2,borderwidth=0,highlightthickness=0)
        self.log.pack(fill='x',padx=12,pady=(0,10))
        for tag,color in (('time',C['muted']),('ok',C['ok']),('warn',C['warn']),('bad',C['bad']),('info',C['ink'])):
            self.log.tag_configure(tag,foreground=color)

    def _tabs(self):
        ttk.Label(self.root,textvariable=self.auto,foreground=C['muted']).pack(side='bottom',anchor='w',padx=20,pady=(0,4))
        nb=ttk.Notebook(self.root);nb.pack(side='bottom',fill='x',padx=20,pady=(4,6))
        t1=ttk.Frame(nb,style='Panel.TFrame');nb.add(t1,text='  Equipamentos  ')
        self._btn(t1,'+ Adicionar equipamento',self.add,'Cadastre um roteador, servidor ou serviço pelo IP e pela porta TCP.','Accent.TButton').pack(side='left',padx=(12,4),pady=12)
        self._btn(t1,'Remover',self.remove,'Remove o equipamento selecionado (o histórico já coletado fica no banco).').pack(side='left',padx=4)
        self._btn(t1,'Gráfico detalhado',self.chart,'Mostra as últimas 120 verificações do equipamento selecionado.').pack(side='left',padx=4)
        self._btn(t1,'Exportar selecionado',lambda:self.export(selected=True),'Exporta só o equipamento selecionado; é o formato usado para treinar a IA.').pack(side='left',padx=4)
        t2=ttk.Frame(nb,style='Panel.TFrame');nb.add(t2,text='  Laboratório (teste)  ')
        self._btn(t2,'1. Preparar',self.prepare_lab,'Cria um serviço de teste nesta máquina (127.0.0.1). Não mexe na sua rede.').pack(side='left',padx=(12,4),pady=12)
        self._btn(t2,'2. Simular queda',self.fail_lab,'Desliga o serviço de teste para ver o monitor detectar a falha.','Danger.TButton').pack(side='left',padx=4)
        self._btn(t2,'3. Religar',self.restore_lab,'Religa o serviço de teste. O monitor nunca faz isso sozinho.').pack(side='left',padx=4)
        ttk.Label(t2,text='Use para demonstrar o monitor sem derrubar nada de verdade.',style='Hint.TLabel').pack(side='left',padx=12)
        t3=ttk.Frame(nb,style='Panel.TFrame');nb.add(t3,text='  Inteligência artificial  ')
        self._btn(t3,'Treinar IA',self.train,'Usa as 300+ verificações normais mais recentes do equipamento selecionado (cerca de 15 min com intervalo de 3 s), ignorando falhas isoladas e retransmissões. Você confirma antes.','Accent.TButton').pack(side='left',padx=(12,4),pady=12)
        self._btn(t3,'Treinar com CSV…',self.train_from_csv,'Opção avançada: escolha um CSV exportado e já rotulado como normal.').pack(side='left',padx=4)
        self._btn(t3,'Desativar IA',self.disable_ai,'Apaga o modelo do equipamento selecionado. As regras continuam funcionando.').pack(side='left',padx=4)
        self._btn(t3,'Rotular intervalo',self.label,'Marque intervalos de amostras como normais (0) ou anomalia (1), com justificativa.').pack(side='left',padx=4)
        self._btn(t3,'Avaliar IA × regras',self.ml,'Compara IA e regras em um CSV rotulado e salva o relatório em JSON.').pack(side='left',padx=4)
        self._btn(t3,'Métricas',self.metrics,'Mostra incidentes, tempos de detecção e matrizes de confusão.').pack(side='left',padx=4)
        self.notebook=nb

    def _context_menu(self,event):
        row=self.tree.identify_row(event.y)
        if not row:return
        self.tree.selection_set(row)
        menu=tk.Menu(self.root,tearoff=0)
        menu.add_command(label='Gráfico detalhado',command=self.chart)
        menu.add_command(label='Exportar este equipamento',command=lambda:self.export(selected=True))
        menu.add_separator()
        menu.add_command(label='Treinar IA deste equipamento',command=self.train)
        menu.add_command(label='Desativar IA',command=self.disable_ai)
        menu.add_separator()
        menu.add_command(label='Remover',command=self.remove)
        try:menu.tk_popup(event.x_root,event.y_root)
        finally:menu.grab_release()

    def _build_chart(self):
        try:
            self.canvas=tk.Canvas(self.chart_host,height=210,bg=C['panel'],highlightthickness=0)
            self.canvas.pack(fill='both',expand=True)
            self.canvas.bind('<Configure>',lambda e:self._draw_live())
            self._draw_live()
        except Exception:
            self.canvas=None

    def _selected_or_first(self):
        sel=self.tree.selection()
        if sel:return sel[0]
        return next(iter(self.history),None)

    def _draw_live(self):
        cv=self.canvas
        if cv is None:return
        key=self._selected_or_first()
        cv.delete('all')
        w=max(cv.winfo_width(),300);h=max(cv.winfo_height(),170)
        l,r,t,b=48,14,14,24
        hist=list(self.history.get(key,[]))
        if not hist:
            cv.create_text(w/2,h/2,text='Inicie o monitoramento e selecione\num equipamento para ver o gráfico',fill=C['muted'],font=(FONT,10),justify='center')
            return
        lat=[ms for ok,ms in hist if ok and ms is not None]
        peak=max(lat+[1.0])*1.2
        for frac in (0,.5,1):
            y=h-b-(h-t-b)*frac
            cv.create_line(l,y,w-r,y,fill=C['soft'])
            cv.create_text(l-6,y,text=f'{peak*frac:.0f} ms' if peak>=10 else f'{peak*frac:.1f} ms',anchor='e',fill=C['muted'],font=(FONT,8))
        step=(w-l-r)/max(1,HISTORY-1);x0=w-r-(len(hist)-1)*step;prev=None
        if lat:
            avg=sum(lat)/len(lat);ya=h-b-(avg/peak)*(h-t-b)
            cv.create_line(l,ya,w-r,ya,fill=C['muted'],dash=(4,3))
            cv.create_text(l+4,ya-7,text='média',anchor='w',fill=C['muted'],font=(FONT,8))
        for i,(ok,ms) in enumerate(hist):
            x=x0+i*step
            if not ok or ms is None:
                cv.create_rectangle(x-step/2,t,x+step/2,h-b,fill=C['bad_bg'],outline='')
                cv.create_line(x,h-b-8,x,h-b,fill=C['bad'],width=3);prev=None;continue
            y=h-b-(ms/peak)*(h-t-b)
            if prev:cv.create_line(prev[0],prev[1],x,y,fill=C['accent'],width=2)
            prev=(x,y)
        if prev:
            cv.create_oval(prev[0]-4,prev[1]-4,prev[0]+4,prev[1]+4,fill=C['accent'],outline=C['panel'],width=2)
        cv.create_text(l,h-6,text=f'últimas {len(hist)} verificações · faixas vermelhas = sem conexão',anchor='w',fill=C['muted'],font=(FONT,8))
        fails=sum(1 for ok,_ in hist if not ok)
        name=self.names.get(key,'Equipamento')
        if lat:
            self.detail.set(f'{name}: agora {fmt_ms(hist[-1][1])} · média {fmt_ms(sum(lat)/len(lat))} · {fails} falha(s) no gráfico')
        else:
            self.detail.set(f'{name}: sem conexão nas últimas {len(hist)} verificações')

    # ---------- comportamento ----------
    def running(self):
        return self.thread is not None and self.thread.is_alive()

    def idle_required(self):
        if self.running() or self.busy:
            messagebox.showinfo('Monitorando','Pare o monitoramento (■ Parar) antes de alterar a configuração.')
            return False
        return True

    def logline(self,text,kind=None):
        kind=kind or event_kind(text)
        self.log.configure(state='normal')
        self.log.insert('end',datetime.now().strftime('%H:%M:%S')+'  ',('time',))
        self.log.insert('end',text+'\n',(kind,))
        self.log.see('end');self.log.configure(state='disabled')

    def refresh(self):
        for i in self.tree.get_children(): self.tree.delete(i)
        targets=self.store.targets()
        self.names={t['id']:t['name'] for t in targets}
        for t in targets:
            self.tree.insert('', 'end',iid=t['id'],values=(t['name'],f"{t['host']}:{t['port']}",status_label('Aguardando'),AI_LABEL['Sem modelo'],'—','—','—'),tags=('Aguardando',))
        if getattr(self,'banner_label',None) is not None:self._update_banner()

    def _update_banner(self):
        now=time.time()
        rows=[{'name':n,'status':self.last.get(k,'Aguardando'),'down_since':self.down_since.get(k)} for k,n in self.names.items()]
        kind,text=overview(rows,self.running(),now)
        self.banner.set(text)
        try:self.banner_label.configure(style={'idle':'BannerIdle','ok':'BannerOk','warn':'BannerWarn','bad':'BannerBad'}[kind]+'.TLabel')
        except Exception:pass
        self.clock.set(f'Monitorando há {fmt_duration(now-self.started_at)}' if self.started_at and self.running() else '')

    def add(self):
        if not self.idle_required(): return
        win=tk.Toplevel(self.root);win.title('Adicionar equipamento');win.resizable(False,False)
        frm=ttk.Frame(win,padding=18);frm.pack()
        ttk.Label(frm,text='Qualquer equipamento que aceite conexão TCP: roteador, servidor, impressora, site.',foreground=C['muted']).grid(row=0,column=0,columnspan=2,sticky='w',pady=(0,10))
        entries=[]
        fields=[('Nome','Ex.: Roteador da sala','Roteador'),('IP','Ex.: 192.168.0.1 (veja “Gateway Padrão” no ipconfig)',''),
                ('Porta TCP','80 = página web/roteador · 443 = HTTPS','443')]
        for i,(title,hint,default) in enumerate(fields):
            ttk.Label(frm,text=title).grid(row=1+2*i,column=0,sticky='w',pady=(6,0))
            e=ttk.Entry(frm,width=34);e.insert(0,default);e.grid(row=1+2*i,column=1,padx=10,pady=(6,0));entries.append(e)
            ttk.Label(frm,text=hint,foreground=C['muted'],font=(FONT,8)).grid(row=2+2*i,column=1,sticky='w',padx=10)
        def save():
            try: self.store.add(*(e.get() for e in entries));self.refresh();win.destroy()
            except (ValueError,OverflowError) as exc: messagebox.showerror('Cadastro',f'Não foi possível salvar: {exc}\nUse um IP numérico (ex.: 192.168.0.1) e porta de 1 a 65535.')
        ttk.Button(frm,text='Salvar',style='Accent.TButton',command=save).grid(row=8,column=1,pady=(14,0),sticky='e')
        entries[0].focus_set();win.bind('<Return>',lambda e:save())

    def remove(self):
        if not self.idle_required(): return
        for key in self.tree.selection():
            with self.store.connect() as c: c.execute('DELETE FROM targets WHERE id=? AND lab=0',(key,))
        self.refresh()

    def prepare_lab(self):
        if not self.idle_required(): return
        try:
            existing_saved=[t for t in self.store.targets() if t['lab']]
            if self.lab.port is None and existing_saved:self.lab.port=existing_saved[0]['port']
            self.lab.start()
            existing=[t for t in self.store.targets() if t['lab']]
            if existing:
                self.lab_id=existing[0]['id']
                with self.store.connect() as c:c.execute('UPDATE targets SET port=? WHERE id=?',(self.lab.port,self.lab_id))
            else:
                self.lab_id=self.store.add('LAB LOCAL (não é Internet)','127.0.0.1',self.lab.port,True)
            self.refresh();self.logline('Laboratório preparado. Clique em ▶ Iniciar e depois em “2. Simular queda”.')
        except Exception as exc: messagebox.showerror('Laboratório',str(exc))

    def fail_lab(self):
        if not self.running() or not self.lab_id or getattr(self,'engine',None) is None: return messagebox.showinfo('Laboratório','Prepare o laboratório e clique em ▶ Iniciar primeiro.')
        if self.last.get(self.lab_id)!='Respondendo': return messagebox.showinfo('Laboratório','Espere o laboratório ficar Online antes de simular outra queda.')
        when=self.lab.fail()
        self.store.event('falha_induzida',json.dumps({'target':self.lab_id,'epoch':when,'run':self.engine.run}))
        self.logline('Falha TCP real induzida no laboratório (serviço de teste desligado).')

    def restore_lab(self):
        if self.lab_id:
            try:
                self.lab.start()
                self.store.event('restauracao_manual',json.dumps({'target':self.lab_id,'epoch':time.time(),'run':self.engine.run if getattr(self,'engine',None) is not None else None}))
                self.logline('Laboratório religado manualmente; o incidente fecha após 2 verificações boas.')
            except Exception as exc: messagebox.showerror('Laboratório',str(exc))

    def start(self):
        if self.running() or self.busy: return
        try:
            interval=float(str(self.interval.get()).replace(',','.'))
            if not 1<=interval<=60: raise ValueError()
        except ValueError: return messagebox.showerror('Intervalo','Informe um intervalo de 1 a 60 segundos.')
        targets=self.store.targets()
        if not targets: return messagebox.showinfo('Equipamentos','Adicione pelo menos um equipamento (aba Equipamentos) ou prepare o laboratório.')
        if any(t['lab'] for t in targets) and not self.lab_id:
            return messagebox.showinfo('Laboratório','Clique em “1. Preparar” na aba Laboratório antes de iniciar.')
        self.stop_event.clear()
        self.last={};self.fails={};self.goods={};self.down_since={};self.stats={}
        self.started_at=time.time()
        def worker():
            self.engine=None
            try:
                self.engine=Engine(self.store)
                for target in targets:
                    model_path=self.model_dir/(target['id']+'.json')
                    if model_path.exists():
                        try:
                            self.engine.detectors[target['id']]=Detector.load(model_path,target)
                            self.messages.put(('log','IA carregada para '+target['name']))
                        except Exception as exc:
                            self.messages.put(('log','IA indisponível para '+target['name']+': '+str(exc)))
                while not self.stop_event.is_set():
                    started=time.monotonic()
                    for target in targets:
                        if self.stop_event.is_set(): break
                        ok,ms,error=probe(target['host'],target['port'])
                        status=self.engine.accept(target,ok,ms,error)
                        self.messages.put(('sample',target,status,ms))
                    self.stop_event.wait(max(0,interval-(time.monotonic()-started)))
            except Exception as exc:
                self.messages.put(('error',str(exc)))
            finally:
                try:
                    if self.engine is not None:self.engine.finish()
                except Exception as exc:
                    self.messages.put(('error','Erro ao encerrar sessão: '+str(exc)))
                finally:
                    self.messages.put(('stopped',))
        self.thread=threading.Thread(target=worker,daemon=True);self.thread.start()
        self._state_style('Run.State.TLabel','●  MONITORANDO')
        self.status.set(f'Monitorando a cada {interval:g} s · incidente após {FAILURES_TO_INCIDENT} falhas seguidas · encerra após {GOOD_TO_RECOVER} verificações boas')
        self.logline('Monitoramento iniciado.')
        if getattr(self,'banner_label',None) is not None:self._update_banner()

    def _state_style(self,style,text):
        # Tolerante a instâncias parciais usadas nos testes de contrato.
        if getattr(self,'state_text',None) is not None:self.state_text.set(text)
        label=getattr(self,'state_label',None)
        if label is not None:
            try:label.configure(style=style)
            except Exception:pass

    def stop(self):
        self.stop_event.set();self.status.set('Parando… aguardando a verificação em andamento.')

    def _update_cards(self):
        values=list(self.last.values())
        for key in ('Respondendo','Suspeita','Incidente'):
            self.cards[key].set(str(values.count(key)))
        self.cards['IA'].set(str(sum(1 for v in self.last_ai.values() if v=='ANOMALIA')))

    def _row_values(self,t,status,ai,ms):
        key=t['id'];now=time.time()
        ok_count,total=self.stats.get(key,(0,0))
        disp=f'{100*ok_count/total:.1f}%'.replace('.',',') if total else '—'
        label=status_label(status,self.fails.get(key,0),ms is not None,self.goods.get(key,0),self.down_since.get(key),now)
        return (t['name'],f"{t['host']}:{t['port']}",label,AI_LABEL.get(ai,ai),fmt_ms(ms),disp,datetime.now().strftime('%H:%M:%S'))

    def poll(self):
        try:
            while True:
                msg=self.messages.get_nowait()
                if msg[0]=='sample':
                    _,t,result,ms=msg
                    key=t['id'];status=result['status'];ok=ms is not None
                    ai='Erro de IA' if result['ai_error'] else ('Sem modelo' if result['ai_alert'] is None else ('ANOMALIA' if result['ai_alert'] else 'Padrão compatível'))
                    old=self.last.get(key);self.last[key]=status
                    self.names.setdefault(key,t['name'])
                    self.fails[key]=0 if ok else self.fails.get(key,0)+1
                    self.goods[key]=self.goods.get(key,0)+1 if ok else 0
                    if status=='Incidente' and old!='Incidente':self.down_since[key]=time.time()
                    if status!='Incidente':self.down_since.pop(key,None)
                    okc,tot=self.stats.get(key,(0,0));self.stats[key]=(okc+int(ok),tot+1)
                    self.history.setdefault(key,deque(maxlen=HISTORY)).append((ok,ms))
                    if self.tree.exists(key):
                        self.tree.item(key,values=self._row_values(t,status,ai,ms),tags=(status,))
                    if status!=old:
                        text={'Respondendo':'voltou a responder (online)' if old else 'online',
                              'Suspeita':'instável: falhou, aguardando confirmação',
                              'Incidente':'FORA DO AR: incidente confirmado'}.get(status,status)
                        self.logline(t['name']+': '+text)
                    if ai!=self.last_ai.get(key):
                        if ai!='Sem modelo' or key in self.last_ai:self.logline(t['name']+' · IA: '+AI_LABEL.get(ai,ai))
                        self.last_ai[key]=ai
                    self.summary.set(' | '.join(f'{s}: {list(self.last.values()).count(s)}' for s in ['Respondendo','Suspeita','Incidente']))
                    self._update_cards()
                    if self._selected_or_first()==key:self._draw_live()
                elif msg[0]=='error':
                    self.logline('ERRO: '+msg[1],'bad')
                    self.store.event('erro_interface',msg[1])
                    messagebox.showerror('Monitor',msg[1])
                elif msg[0]=='info':
                    self.busy=False;messagebox.showinfo('IA',msg[1])
                elif msg[0]=='task_error':
                    self.busy=False;self.logline(msg[1],'bad');messagebox.showerror('IA',msg[1])
                elif msg[0]=='log': self.logline(msg[1])
                else:
                    if not self.running():
                        self.status.set('Parado. O histórico continua salvo.')
                        self._state_style('State.TLabel','PARADO')
                        self.logline('Monitoramento parado.','info')
        except queue.Empty: pass
        self._tick+=1
        if self._tick%6==0 and getattr(self,'banner_label',None) is not None:self._update_banner()
        self.root.after(150,self.poll)

    def export(self,selected=False):
        if not self.idle_required(): return
        selection=self.tree.selection()
        if selected and not selection:return messagebox.showinfo('Exportar','Selecione um equipamento na tabela.')
        path=filedialog.askdirectory(title='Escolha a pasta para salvar as evidências')
        if path:
            try:
                dest=Path(path)/('NetAI_'+datetime.now().strftime('%Y%m%d_%H%M%S_%f'))
                self.store.export(dest,selection[0] if selected else None)
                self.logline('Evidências exportadas para '+str(dest),'ok')
                messagebox.showinfo('Exportação','CSVs, cópia do banco e métricas salvos em:\n'+str(dest))
            except Exception as exc: messagebox.showerror('Exportação',str(exc))

    def metrics(self):
        win=tk.Toplevel(self.root);win.title('Métricas (laboratório e rede real separados)')
        text=tk.Text(win,width=95,height=30,font=('Consolas',9));text.pack(fill='both',expand=True)
        text.insert('1.0',json.dumps(self.store.metrics(),indent=2,ensure_ascii=False));text.configure(state='disabled')

    def label(self):
        if not self.idle_required(): return
        sel=self.tree.selection()
        if not sel: return messagebox.showinfo('Rótulos','Selecione um equipamento. Os IDs das amostras estão no samples.csv exportado.')
        win=tk.Toplevel(self.root);win.title('Rotular amostras (revisão humana)')
        frm=ttk.Frame(win,padding=18);frm.pack()
        ttk.Label(frm,text='Use evidência independente (ex.: horário anotado da queda), não o alerta do sistema.',foreground=C['muted']).grid(row=0,column=0,columnspan=2,sticky='w',pady=(0,8))
        fields=[]
        for i,label in enumerate(['ID inicial','ID final','Rótulo: 0 normal / 1 anomalia','Justificativa / evidência']):
            ttk.Label(frm,text=label).grid(row=1+i,column=0,sticky='w',pady=6)
            e=ttk.Entry(frm,width=48);e.grid(row=1+i,column=1,padx=8);fields.append(e)
        def save():
            try:
                a,b,y=int(fields[0].get()),int(fields[1].get()),int(fields[2].get())
                note=fields[3].get().strip()
                if a>b or y not in (0,1) or len(note)<8: raise ValueError('Intervalo, rótulo ou justificativa inválidos (justificativa com 8+ caracteres).')
                count=self.store.label(sel[0],a,b,y,note)
                messagebox.showinfo('Rótulos',f'{count} amostras rotuladas.');win.destroy()
            except ValueError as exc: messagebox.showerror('Rótulos',str(exc))
        ttk.Button(frm,text='Registrar revisão humana',style='Accent.TButton',command=save).grid(row=6,column=1,pady=(12,0),sticky='e')

    def ml(self):
        if not self.idle_required():return
        selection=self.tree.selection()
        if not selection:return messagebox.showinfo('Avaliação','Selecione o equipamento cujo CSV será avaliado.')
        target=next(t for t in self.store.targets() if t['id']==selection[0])
        path=filedialog.askopenfilename(title='CSV rotulado do equipamento (80% normal no início, teste no final)',filetypes=[('CSV','*.csv')])
        if not path: return
        out=filedialog.asksaveasfilename(title='Salvar comparação',defaultextension='.json')
        if not out: return
        self.busy=True
        def run():
            try:
                from netai.ml import read_rows
                rows,_=read_rows(path,'laboratorio' if target['lab'] else 'real')
                if rows[0]['target']!=target['id']:raise ValueError('CSV de outro alvo.')
                evaluate(path,out,origin='laboratorio' if target['lab'] else 'real')
                self.messages.put(('info','Avaliação concluída e salva em '+out))
            except ImportError: self.messages.put(('task_error','Instale os extras de IA usando PREPARAR_WINDOWS.bat.'))
            except Exception as exc: self.messages.put(('task_error','Avaliação recusada: '+str(exc)))
        threading.Thread(target=run,daemon=True).start()

    def train(self):
        """Treino guiado: encontra o trecho normal mais recente e pede confirmação ao operador."""
        if not self.idle_required():return
        sel=self.tree.selection()
        if not sel:return messagebox.showinfo('Treinar IA','Selecione na tabela o equipamento que a IA vai aprender.')
        target=next(t for t in self.store.targets() if t['id']==sel[0])
        with self.store.connect() as c:
            rows=[dict(r) for r in c.execute('SELECT id,target,run,epoch,ok,latency_ms,label,origin,rule_alert FROM samples WHERE target=? ORDER BY id',(target['id'],))]
        part,info=select_training_rows(rows)
        if part is None:
            return messagebox.showinfo('Treinar IA',f'A IA precisa de pelo menos {MIN_NORMAL} verificações normais recentes de “{target["name"]}” '
                f'(cerca de {MIN_NORMAL*3//60} minutos com intervalo de 3 s, sem quedas confirmadas).\n\n'
                f'Encontrei {info["normais"]} desde o último incidente ou pausa longa '
                f'({info["falhas_ignoradas"]} falhas isoladas e {info["lentas_ignoradas"]} conexões lentas foram ignoradas).\n\n'
                'Deixe o monitor rodando mais tempo sem mexer na rede e tente de novo.')
        hora=lambda e:datetime.fromtimestamp(float(e)).strftime('%d/%m %H:%M:%S')
        extra=''
        if info['falhas_ignoradas'] or info['lentas_ignoradas']:
            extra=(f'\n\nFicam de fora {info["falhas_ignoradas"]} falhas isoladas e {info["lentas_ignoradas"]} conexões de 0,9 s ou mais '
                   '(retransmissão do TCP); a IA vai tratá-las como fora do padrão.')
        if not messagebox.askyesno('Treinar IA',f'Usar {len(part)} verificações de “{target["name"]}”, de {hora(part[0]["epoch"])} até {hora(part[-1]["epoch"])}, '
                f'como o comportamento NORMAL deste equipamento?{extra}\n\nConfirme só se a rede estava funcionando como de costume nesse período.'):return
        self.busy=True
        def work():
            try:
                for a,b in contiguous_id_ranges(part,rows):
                    self.store.label(target['id'],a,b,0,'Revisado pelo operador na interface: conexão normal (sucesso, fora de incidente, abaixo de 0,9 s) usada no perfil de treino')
                self.model_dir.mkdir(parents=True,exist_ok=True)
                path=self.model_dir/('treino_'+target['id']+'.csv')
                write_training_csv(path,part)
                detector=Detector.train_csv(path,target)
                detector.save(self.model_dir/(target['id']+'.json'))
                self.store.event('perfil_treinado',json.dumps({'target':target['id'],'model_id':detector.profile['model_id'],'origin':detector.profile['origin'],'amostras':len(part),'csv':str(path)}))
                self.messages.put(('info',f'IA treinada com {len(part)} verificações normais de “{target["name"]}”.\n\nClique em ▶ Iniciar: a coluna IA passa a mostrar ✔ Normal ou ⚠ Fora do padrão.'))
            except Exception as exc:self.messages.put(('task_error','Treino recusado: '+str(exc)))
        threading.Thread(target=work,daemon=True).start()

    def train_from_csv(self):
        if not self.idle_required():return
        sel=self.tree.selection()
        if not sel:return messagebox.showinfo('Treinar IA','Selecione o equipamento na tabela.')
        target=next(t for t in self.store.targets() if t['id']==sel[0])
        path=filedialog.askopenfilename(title='CSV normal revisado (mínimo 300 linhas) deste equipamento',filetypes=[('CSV','*.csv')])
        if not path:return
        self.busy=True
        def work():
            try:
                detector=Detector.train_csv(path,target)
                detector.save(self.model_dir/(target['id']+'.json'))
                self.store.event('perfil_treinado',json.dumps({'target':target['id'],'model_id':detector.profile['model_id'],'origin':detector.profile['origin']}))
                self.messages.put(('info','IA treinada. Ao clicar em ▶ Iniciar, a coluna IA passa a avaliar as novas verificações.'))
            except Exception as exc:self.messages.put(('task_error','Treino recusado: '+str(exc)))
        threading.Thread(target=work,daemon=True).start()

    def disable_ai(self):
        if not self.idle_required():return
        for key in self.tree.selection():
            path=self.model_dir/(key+'.json')
            if path.exists():path.unlink();self.store.event('perfil_desativado',key)
        self.logline('IA desativada para o equipamento selecionado; as regras continuam ativas.')

    def chart(self):
        sel=self.tree.selection()
        if not sel: return
        with self.store.connect() as c:
            rows=list(c.execute('SELECT ok,latency_ms FROM samples WHERE target=? ORDER BY id DESC LIMIT 120',(sel[0],)))[::-1]
        win=tk.Toplevel(self.root);win.title(f'{self.names.get(sel[0],"Equipamento")} · últimas 120 verificações')
        canvas=tk.Canvas(win,width=780,height=300,bg='white',highlightthickness=0);canvas.pack(padx=10,pady=10)
        if not rows: canvas.create_text(390,150,text='Sem verificações registradas ainda',fill=C['muted']);return
        peak=max([r['latency_ms'] or 0 for r in rows]+[1])
        canvas.create_text(10,12,anchor='nw',text=f'Tempo de conexão TCP (ms)  ·  máximo {peak:.2f} ms'.replace('.',','),font=(FONT,10,'bold'),fill=C['ink'])
        canvas.create_line(35,245,725,245,fill=C['line'])
        points=[]
        for i,r in enumerate(rows):
            x=35+i*690/max(1,len(rows)-1)
            if not r['ok']:
                canvas.create_line(x,245,x,260,fill=C['bad'],width=3);points=[]
            else:
                y=240-(r['latency_ms']/peak)*190
                if points: canvas.create_line(points[-2],points[-1],x,y,fill=C['accent'],width=2)
                canvas.create_oval(x-2,y-2,x+2,y+2,fill=C['accent'],outline='');points=[x,y]
        canvas.create_text(10,290,anchor='sw',text='Traços vermelhos = sem conexão. Uma falha TCP isolada não significa queda de toda a Internet.',fill=C['muted'],font=(FONT,9))

    def close(self):
        self.stop_event.set()
        if self.running() or self.busy:
            self.status.set('Encerrando com segurança…');self.root.after(150,self.close);return
        self.lab.stop();self.root.destroy()

if __name__=='__main__':
    root=tk.Tk();App(root);root.mainloop()
