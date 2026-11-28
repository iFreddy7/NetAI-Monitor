# Revisão 5.3.1

- Versão do aplicativo centralizada em netai.core.APP_VERSION; diagnóstico e laboratório deixaram de gravar
  o texto fixo 5.3.0, e a limitação do laboratório agora cita o sistema operacional detectado
  (antes dizia "mesma máquina Linux" também no Windows).
- Treino guiado da IA adaptado a redes com perda (encontrado na coleta real de 09/11/2026, Wi-Fi
  com 9,5% de timeouts isolados): o perfil normal usa as 300+ conexões bem-sucedidas mais recentes,
  fora de incidente e abaixo de 0,9 s; timeouts isolados e retransmissões de SYN (~1 s) ficam de fora
  e passam a ser tratados como fora do padrão. Para no último incidente ou numa pausa de 30 min.
- Rotulação feita por faixas contínuas, só nas amostras usadas no treino.

# Revisão 5.3

- Interface mais intuitiva (lógica de detecção, IA e exportação inalteradas):
  faixa de situação geral no topo (tudo funcionando / instabilidade / fora do ar com tempo),
  coluna Situação em linguagem simples (Online, Instável 2/3, Fora do ar · mm:ss, Recuperando 1/2),
  colunas de Latência formatada e Disponibilidade da sessão, IA com rótulos claros,
  eventos recentes coloridos ao lado do gráfico, gráfico com linha de média e valor atual,
  cronômetro da sessão, dicas ao passar o mouse, clique duplo e menu de botão direito na tabela,
  atalhos F5 (iniciar) e F6 (parar), janela de cadastro com exemplos.
- Abas de botões presas no rodapé (antes saíam da tela em monitores mais baixos).
- Treino guiado da IA: o botão Treinar IA encontra o trecho mais recente com 300+ verificações
  seguidas sem falha, pede confirmação ao operador, rotula, gera o CSV e treina. Opção avançada
  “Treinar com CSV…” mantida.
- Novo arquivo tests/test_ui_v53.py; windows_ui_check.py ajustado para 7 colunas.

# Revisão 5.2

- Correção (coleta real no Windows, 08/11/2026): a sonda media a latência com time.monotonic,
  que no Windows/Python 3.12 tem resolução de ~15,6 ms; os valores saíam quantizados
  (0, 15, 16, 31 ms...). A sonda agora usa time.perf_counter (resolução de microssegundos).
  Novo teste de regressão: test_probe_uses_high_resolution_clock.

- Correção (encontrada na validação real no Windows, 08/11/2026): testes liam arquivos sem
  declarar UTF-8; no Windows (cp1252) test_launcher_records_errors falhava ao comparar texto
  acentuado. Testes agora usam encoding='utf-8' e TESTAR.bat ativa PYTHONUTF8=1.

- Interface desktop redesenhada (somente camada visual; detecção, IA e exportação inalteradas):
  cabeçalho, indicador de estado, cartões de resumo (Respondendo, Suspeita, Incidente, IA),
  tabela com cores por estado, gráfico de latência ao vivo e ações organizadas em abas.
- Novo arquivo de testes tests/test_ui_v52.py (histórico limitado, cores por estado, cartões).
- 37 testes automatizados aprovados em Linux com tkinter simulado. A janela real ainda deve
  ser conferida no Windows (VALIDAR_WINDOWS.bat executa o teste gráfico windows_ui_check.py).

# Revisão 5.1

- Correção: falha ao criar uma sessão da Engine agora gera mensagem e encerramento registrados.
- Correção: erro ao gravar a finalização não impede a emissão do encerramento do worker.
- Abertura por pythonw e callbacks gráficos registram arquivos de exceção.
- Exportações usam microssegundos no nome da pasta para reduzir colisões.
- Diagnóstico nativo Windows, com verificação explícita do sistema operacional, testes e evidências.
- Teste real de janela Tkinter em banco isolado: incidente, ausência de reparo, restauração, gráfico e exportação.
- Observação de conectividade real em serviços de referência, com erros preservados.
- Relatório e DOCX formatados segundo guia UNIP; resultados Windows ainda pendentes.
- 33 testes automatizados aprovados em Linux. Isso NÃO constitui validação de Windows.
