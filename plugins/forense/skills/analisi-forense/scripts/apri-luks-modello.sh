#!/bin/bash
# apri-luks-modello.sh: MODELLO da copiare e adattare. Apre in SOLA LETTURA un'immagine grezza con una
# partizione cifrata LUKS (con o senza LVM dentro) e monta la radice in $MNT.
#
# Dove gira: solo come root dentro un ambiente Linux usa-e-getta (macchina virtuale, o contenitore
# avviato con --privileged e senza rete) che abbia cryptsetup, lvm2, kpartx, util-linux e in cui
# l'immagine sia montata in sola lettura. Non sulla postazione d'analisi direttamente.
#
# Uso:
#   1. copiarlo nella cartella di output del caso (es. output/apri.sh) e adattare le variabili qui
#      sotto, ricavate da mmls / fdisk -l, cryptsetup luksDump, vgs / lvs (oppure passarle
#      dall'ambiente: IMG=... PART=... bash -c '. apri.sh; ...');
#   2. nell'ambiente Linux:   bash -c '. /output/apri.sh; COMANDI...; chiudi'
#
# Lo script va caricato con "." (source): definisce la funzione `chiudi`, la chiama subito (per
# togliere resti di un'apertura precedente) e poi apre. `chiudi` va richiamata alla fine di OGNI
# comando: un contenitore privilegiato condivide il kernel della macchina che lo ospita, quindi
# dispositivi loop, LUKS e LVM restano attivi dopo l'uscita se non vengono chiusi.
# Se un passo fallisce stampa una riga che comincia con "ERRORE": controllarla alla prima apertura.
#
# La password sta in un file che contiene solo la password, senza ritorno a capo; non va scritta
# sulla riga di comando né nel registro delle attività.

case "${1:-}" in -h|--help) sed -n '2,22p' "${BASH_SOURCE[0]:-$0}" | sed 's/^# \{0,1\}//'; exit 0 ;; esac

IMG="${IMG:-/evidenze/disco.raw}"            # immagine grezza
PART="${PART:-3}"                            # numero della partizione LUKS
VG="${VG-}"                                  # gruppo di volumi LVM dentro LUKS (vuoto se non c'è LVM)
LV="${LV-}"                                  # volume logico con la radice (vuoto se non c'è LVM)
PW_FILE="${PW_FILE:-/output/password.txt}"   # file con la sola password
MNT="${MNT:-/mnt/r}"                         # punto di montaggio
NOME="${NOME:-cr}"                           # nome del dispositivo aperto in /dev/mapper
OPZ_MOUNT="${OPZ_MOUNT:-ro,noload}"          # ext4: ro,noload   XFS: ro,norecovery
export TZ=UTC LC_ALL=C

chiudi() {
  umount "$MNT" 2>/dev/null
  [ -n "$VG" ] && vgchange -an "$VG" >/dev/null 2>&1
  cryptsetup close "$NOME" 2>/dev/null
  for l in $(losetup -j "$IMG" | cut -d: -f1); do kpartx -d "$l" >/dev/null 2>&1; losetup -d "$l" 2>/dev/null; done
}

chiudi
L=$(losetup -r -f --show -P "$IMG") || echo "ERRORE losetup"
kpartx -ar "$L" >/dev/null 2>&1
P=/dev/mapper/$(basename "$L")p$PART; [ -e "$P" ] || P=${L}p$PART
cryptsetup open --readonly --type luks "$P" "$NOME" -d "$PW_FILE" || echo "ERRORE cryptsetup"
if [ -n "$VG" ]; then
  vgscan >/dev/null 2>&1; vgchange -ay "$VG" >/dev/null 2>&1; dmsetup mknodes
  D=/dev/mapper/$(echo "$VG" | sed 's/-/--/g')-$(echo "$LV" | sed 's/-/--/g')
else
  D=/dev/mapper/$NOME
fi
mkdir -p "$MNT"; mount -o "$OPZ_MOUNT" "$D" "$MNT" || echo "ERRORE mount"
