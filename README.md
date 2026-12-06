# Digital Forensics & Incident Triage Notes

Appunti operativi e procedure standard da linea di comando per la preservazione dell'integrità dei dati, l'acquisizione di immagini forensi e l'analisi preliminare dei log su sistemi Unix-like e Linux.

## Aree coperte

1. **Catena di Custodia e Integrità (Hashing):** verifica crittografica prima e dopo ogni operazione di copia.
2. **Acquisizione Bit-Stream:** creazione di immagini forensi (`dd` / `dc3dd`) con calcolo dell'impronta hash.
3. **Analisi File System e Metadati:** estrazione timeline MACB (`stat`, `find`), ricerca file modificati di recente e verifica permessi anomali (SUID/SGID).
4. **Log Analysis & Triage:** ispezione log di autenticazione e kernel (`journalctl`, `/var/log/auth.log`, `/var/log/secure`).

## Riferimento rapido comandi

### Verifica integrità file / immagini
```bash
sha256sum immagine_disco.dd > immagine_disco.dd.sha256
sha256sum -c immagine_disco.dd.sha256

Analisi timeline e file anomali
Bash

# File modificati nelle ultime 24 ore
find / -xdev -mtime -1 -ls 2>/dev/null

# Ricerca binari con bit SUID attivo
find / -xdev -perm -4000 -type f 2>/dev/null

Triage log di autenticazione
Bash

# Tentativi di accesso SSH falliti su sistemi con systemd
journalctl -u sshd --no-pager | grep -iE "failed|invalid"

### Controlli di integrità ricorsivi e verifica permessi

```bash
# Generazione impronte SHA-256 per tutti i file di una directory critica
find /etc -type f -exec sha256sum {} + > etc_baseline.sha256

# Confronto successivo con la baseline salvata
sha256sum -c etc_baseline.sha256 --quiet
