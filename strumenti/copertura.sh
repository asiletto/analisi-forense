#!/bin/sh
# Lancia tutte le prove (prove/prova_*.py) sotto coverage, anche nei sottoprocessi `uv run`
# che le prove avviano, e stampa la copertura di plugins/forense (prove escluse).
#
#   strumenti/copertura.sh            # riepilogo per file, dal meno coperto
#   strumenti/copertura.sh -m         # con le righe scoperte
#   JOBS=4 strumenti/copertura.sh     # prove in parallelo (predefinito: 6)
#
# Come funziona: coverage viene installato in una cartella temporanea messa nel PYTHONPATH,
# con un sitecustomize.py che chiama coverage.process_startup() quando c'è
# COVERAGE_PROCESS_START. Così ogni interprete avviato da `uv run` (anche quelli degli
# script lanciati dalle prove) registra i propri dati, che alla fine si combinano.
# Non modifica il repository: tutto sta nella cartella temporanea, tolta all'uscita.
# Esce con 1 se una prova fallisce (i log delle prove fallite sono stampati).
set -eu

RADICE=$(cd "$(dirname "$0")/.." && pwd)
JOBS=${JOBS:-6}
DETTAGLIO=""
[ "${1:-}" = "-m" ] && DETTAGLIO="-m"

TMP=$(mktemp -d "${TMPDIR:-/tmp}/copertura.XXXXXX")
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/site" "$TMP/dati" "$TMP/log"

PY=$(uv python find '>=3.11,<3.15')
uv pip install -q --python "$PY" --target "$TMP/site" coverage

cat > "$TMP/site/sitecustomize.py" <<'EOF'
import os
if os.environ.get("COVERAGE_PROCESS_START"):
    try:
        import coverage
        coverage.process_startup()
    except Exception:
        pass
EOF

cat > "$TMP/coveragerc" <<EOF
[run]
parallel = True
data_file = $TMP/dati/.coverage
source = $RADICE/plugins/forense
omit =
    */prove/*
    */__pycache__/*
[report]
precision = 1
sort = cover
skip_covered = False
EOF

cat > "$TMP/una.sh" <<'EOF'
#!/bin/sh
log="$LOGDIR/$(echo "$1" | tr / _).log"
if uv run -q "$1" > "$log" 2>&1; then echo "ok $1"; else echo "FALLITA $1"; fi
EOF
chmod +x "$TMP/una.sh"

export COVERAGE_PROCESS_START="$TMP/coveragerc" PYTHONPATH="$TMP/site" LOGDIR="$TMP/log"
find "$RADICE/plugins" -name 'prova_*.py' -path '*/prove/*' | sort \
    | xargs -P "$JOBS" -n 1 "$TMP/una.sh" > "$TMP/esiti.txt"
unset COVERAGE_PROCESS_START

TOTALI=$(wc -l < "$TMP/esiti.txt" | tr -d ' ')
FALLITE=$(grep -c '^FALLITA' "$TMP/esiti.txt" || true)

cd "$TMP"
"$PY" -m coverage combine --rcfile="$TMP/coveragerc" -q
"$PY" -m coverage report --rcfile="$TMP/coveragerc" $DETTAGLIO | sed "s#$RADICE/##"

echo
echo "prove: $TOTALI, fallite: $FALLITE"
if [ "$FALLITE" -gt 0 ]; then
    grep '^FALLITA' "$TMP/esiti.txt" | while read -r _ prova; do
        echo "--- $prova"
        tail -20 "$TMP/log/$(echo "$prova" | tr / _).log"
    done
    exit 1
fi
