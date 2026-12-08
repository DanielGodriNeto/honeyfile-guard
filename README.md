# Honeyfile Guard

Monitor leve de **arquivos isca (honeyfiles)** para Windows baseado em **SACL + Windows Security Event ID 4663**.

Quando um processo fora da allowlist tenta ler (`ReadData`) um dos arquivos isca, o watcher:
1. Tenta encerrar o processo imediatamente (`TerminateProcess`).
2. Se falhar (ex.: proteção ou race), suspende todas as threads do processo (`NtSuspendProcess`).
3. Registra o evento em `%LOCALAPPDATA%\HoneyfileGuard\alerts.jsonl` e exibe uma notificação no Windows.

## Arquitetura

```
[Processo suspeito lê arquivo isca]
        │
        ▼ (Kernel NTFS + SACL)
[Windows Security Log - Event ID 4663 (ReadData)]
        │
        ▼ (wevtapi.dll / EvtSubscribe em tempo real)
[HoneyfileWatcher] ──► (Allowlist / PID crítico / Dedup 5s) ──► Ignora
        │
        ▼ (Processo não autorizado)
[neutralize_process] ──► TerminateProcess ──(falhou?)──► NtSuspendProcess
        │
        ▼
[alerts.jsonl + Notificação Windows]
```

### Arquivos isca padrão
Prefixados com `00_` para aparecerem primeiro em varreduras alfabéticas:
- `%USERPROFILE%\Documents\00_passwords_backup.txt`
- `%USERPROFILE%\Downloads\00_wallet_seed_phrase.txt`
- `%APPDATA%\00_credentials_export.csv`

## Limitações honestas
- **Detecção reativa em user-mode:** sem um driver minifilter de kernel, o evento `4663` é entregue milissegundos *após* a abertura/leitura do arquivo isca. O objetivo é interromper infostealers ou ransomwares no meio da varredura antes que alcancem credenciais reais, não bloquear a primeira syscall.
- **Não substitui antivírus/EDR:** funciona como camada extra de detecção comportamental.
- **Privilégios elevados necessários:** ler o canal `Security` do Event Log e configurar SACLs + `auditpol` exige privilégios de Administrador.
- **Risco de falso positivo:** qualquer utilitário não listado na allowlist (ex.: scripts de backup, indexadores de terceiros) que abrir os arquivos isca será encerrado/suspenso. Personalize a allowlist em `%LOCALAPPDATA%\HoneyfileGuard\config.json` se necessário.

## Instalação (PowerShell como Administrador)

```powershell
Set-Location C:\Users\<SEU_USUARIO>\Documents\Github\honeyfile-guard
.\scripts\install.ps1
```

O instalador:
1. Habilita auditoria de sucesso para `File System` via `auditpol`.
2. Cria os arquivos isca e aplica as SACLs (`Everyone` / `ReadData` / `Success`).
3. Registra a Scheduled Task `HoneyfileGuard` (execução oculta com `pythonw.exe` no logon com privilégios elevados) e inicia o monitor.

## Uso via CLI

```powershell
# Ver estado dos arquivos isca e alertas recentes
python -m honeyfile_guard status

# Retomar um processo caso tenha sido suspenso por falso positivo
python -m honeyfile_guard resume <PID>

# Rodar manualmente em primeiro plano (requer PowerShell elevado)
python -m honeyfile_guard watch
```

## Desinstalação (PowerShell como Administrador)

```powershell
.\scripts\uninstall.ps1
```

## Testes

```powershell
python -m unittest discover -s tests -v
```
