#!/bin/sh
# registra.sh: esegue un comando tenendo il registro delle attività (una riga prima, una riga di esito dopo).

uso() {
cat <<'EOF'
Uso:
  registra.sh "scopo" FILE_OUTPUT -- comando argomenti...
  registra.sh --inizia            crea il registro vuoto, se non esiste
  registra.sh --help

Esegue il comando e scrive nel registro delle attività una riga prima
(ora UTC, comando, scopo) e una riga dopo (codice di uscita, righe prodotte,
righe di errore). Lo standard output va in FILE_OUTPUT, lo standard error in
FILE_OUTPUT.err (resta vuoto se non ci sono errori).

Registro: il file indicato nella variabile REGISTRO; se non è impostata,
output/registro-attivita.md rispetto alla cartella corrente (la cartella del
caso). Se il registro non esiste o non è scrivibile il comando NON parte:
così nessun comando resta fuori dal registro.

Comandi con pipe:
  registra.sh "scopo" FILE -- bash -o pipefail -c 'comando | altro'
(con sh -c il codice registrato sarebbe solo quello dell'ultimo comando).

Il comando viene scritto nel registro così com'è: non passare password o
altri segreti sulla riga di comando (usare un file o lo standard input).
Il comando gira con TZ=UTC.

Codici di uscita: quello del comando; 2 uso errato; 3 registro non scrivibile.
EOF
}

R="${REGISTRO:-output/registro-attivita.md}"

case "${1:-}" in
  -h|--help) uso; exit 0 ;;
  --inizia)
    if [ -e "$R" ]; then echo "il registro esiste già: $R" >&2; exit 0; fi
    mkdir -p "$(dirname "$R")" || exit 3
    printf '# Registro delle attività\n\n| Ora UTC | Comando | Scopo | Esito |\n|---|---|---|---|\n' > "$R" || exit 3
    echo "creato: $R"; exit 0 ;;
esac

[ $# -ge 4 ] && [ "$3" = "--" ] || { uso >&2; exit 2; }
[ -f "$R" ] && [ -w "$R" ] || {
  echo "registro assente o non scrivibile: $R (cartella corrente: $(pwd)). Comando non eseguito." >&2
  echo "Crearlo con: registra.sh --inizia   (oppure impostare REGISTRO)" >&2
  exit 3
}
scopo="$1"; out="$2"; shift 3
export TZ=UTC
cmd=$(printf '%s ' "$@" | tr '\n' ' ' | sed 's/|/\\|/g')
printf '| %s | `%s` | %s | in corso; output in `%s` |\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$cmd" "$scopo" "$out" >> "$R"
"$@" > "$out" 2> "$out.err"; rc=$?
printf '| %s | (esito) | — | codice di uscita %s; %s righe in `%s`; %s righe di errore in `%s.err` |\n' \
  "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$rc" "$(wc -l < "$out" | tr -d ' ')" "$out" "$(wc -l < "$out.err" | tr -d ' ')" "$out" >> "$R"
exit $rc
