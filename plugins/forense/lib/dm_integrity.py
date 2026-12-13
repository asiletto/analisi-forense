"""dm-integrity e dm-crypt con integrità (AEAD) per i volumi LUKS2 creati con `--integrity`.

Formato (kernel Linux, drivers/md/dm-integrity.c e Documentation/admin-guide/device-mapper/dm-integrity.rst):

- all'inizio del dispositivo (per LUKS2: l'`offset` del segmento) c'è il superblocco (8 settori): firma `integrt\\0`,
  versione, `log2_interleave_sectors`, `integrity_tag_size`, `journal_sections`, `provided_data_sectors`, flag,
  `log2_sectors_per_block`;
- poi il giornale: `journal_sections` sezioni, ciascuna di `journal_section_sectors` settori; i primi 8 settori di
  ogni sezione contengono le voci (settore, ultimi byte dei dati, tag), gli altri i dati; l'ultimo quadword di ogni
  settore del giornale è l'identificativo di commit, che serve a ritrovare le sezioni da riprodurre dopo un arresto
  non pulito (come fa il kernel all'attivazione);
- poi le aree dati: ogni area è `metadata_run` settori di tag seguiti da `2^log2_interleave_sectors` settori di dati;
  il tag del blocco b dell'area sta a `b * tag_size` byte dall'inizio dell'area.

LUKS2 con `--integrity` usa dm-crypt con un cifrario AEAD sopra dm-integrity (senza hash interno): il tag del
blocco lo calcola dm-crypt:

- `hmac-sha256` (anche sha1/sha512) con `aes-xts-plain64` e simili: `authenc(hmac(H), xts(C))`; il tag è
  `HMAC(chiave_integrità, settore_LE64 || IV || cifrato)` con IV a 16 byte (plain64 o ESSIV); la chiave del volume è
  `chiave_di_cifratura || chiave_di_integrità` (quest'ultima lunga quanto l'hash);
- `aes-gcm-random` (`--integrity aead`): `gcm(aes)`, nonce da 12 byte scelto a caso a ogni scrittura e salvato
  nel tag; sul disco il tag è `tag_GCM(16) || nonce(12)`; dati autenticati aggiuntivi `settore_LE64 || nonce`.

Si legge a blocchi, si verifica ogni tag e quelli errati sono CONTATI E SEGNALATI (mai nascosti): il dato decifrato è
comunque restituito (come farebbe `--integrity-no-wipe` aprendo con un altro strumento) salvo `rigoroso=True`, che
si ferma al primo tag errato. Non sono letti: giornale con MAC o cifrato, modalità bitmap (se manca il giornale
valido è segnalato), cmac/poly1305. Il giornale (`giornale`) è riprodotto come il kernel quando ha voci valide.
"""
from __future__ import annotations

import hashlib
import hmac
import struct

import cifrari

SB_MAGIC = b"integrt\x00"
SB_SETTORI = 8
GIORNALE_SETTORI_BLOCCO = 8                  # JOURNAL_BLOCK_SECTORS
GIORNALE_DATI_SETTORE = 504                  # 512 - il commit id da 8 byte
PADDING_SETTORI = 8                          # METADATA_PADDING_SECTORS
FLAG_MAC_GIORNALE = 0x1
FLAG_RICALCOLO = 0x2
FLAG_BITMAP_SPORCA = 0x4
FLAG_PADDING_FISSO = 0x8
ID_COMMIT = (0x1111111111111111, 0x2222222222222222, 0x3333333333333333, 0x4444444444444444)
_M64 = (1 << 64) - 1
MAX_ERRORI_ELENCATI = 20


class ErroreIntegrita(Exception):
    """Volume dm-integrity non leggibile o non supportato (o, con `rigoroso`, tag errato): il messaggio è il motivo."""


def _arrotonda(n: int, multiplo: int) -> int:
    return -(-n // multiplo) * multiplo


class DispositivoIntegrity:
    """Geometria e lettura a blocchi di un dispositivo dm-integrity che inizia a `offset` nel file `f`
    (oggetto con seek/read e attributo `lunghezza` oppure `lunghezza` data a parte)."""

    def __init__(self, f, offset: int, lunghezza: int):
        self._f, self._off = f, offset
        if lunghezza < SB_SETTORI * 512:
            raise ErroreIntegrita("il dispositivo dm-integrity è più piccolo del suo superblocco (immagine troncata?)")
        f.seek(offset)
        sb = f.read(64)
        if sb[:8] != SB_MAGIC or len(sb) < 30:
            raise ErroreIntegrita("superblocco dm-integrity non trovato (firma 'integrt' assente): volume danneggiato, "
                                  "non formattato con dm-integrity o `offset` del segmento errato")
        (self.versione, self.log2_interleave, self.tag_size, self.sezioni_giornale, self.settori_dati, self.flag,
         self.log2_spb, _bitmap) = struct.unpack("<BBHIQIBB", sb[8:30])
        if not 1 <= self.versione <= 5:
            raise ErroreIntegrita(f"versione del superblocco dm-integrity non nota ({self.versione})")
        if self.log2_spb > 3 or not 3 <= self.log2_interleave <= 31:
            raise ErroreIntegrita("parametri del superblocco dm-integrity non validi (superblocco corrotto)")
        if self.tag_size < 1 or self.tag_size > 480:
            raise ErroreIntegrita(f"dimensione dei tag dm-integrity non valida ({self.tag_size} byte)")
        if self.flag & FLAG_MAC_GIORNALE:
            raise ErroreIntegrita("giornale dm-integrity con MAC (journal_mac) non supportato: aprire il volume con "
                                  "`cryptsetup open --readonly` in un Linux isolato")
        self.settori_per_blocco = 1 << self.log2_spb
        self.dim_blocco = 512 * self.settori_per_blocco
        self.interleave = 1 << self.log2_interleave
        self.dim_voce = _arrotonda(8 + 8 * self.settori_per_blocco + self.tag_size, 8)
        voci_per_settore = GIORNALE_DATI_SETTORE // self.dim_voce
        if voci_per_settore < 1:
            raise ErroreIntegrita("tag dm-integrity troppo grandi per il giornale (superblocco corrotto)")
        self.voci_per_sezione = voci_per_settore * GIORNALE_SETTORI_BLOCCO
        self.settori_sezione = (self.voci_per_sezione << self.log2_spb) + GIORNALE_SETTORI_BLOCCO
        self.settori_iniziali = SB_SETTORI + self.settori_sezione * self.sezioni_giornale
        padding = 512 * PADDING_SETTORI if self.flag & FLAG_PADDING_FISSO else 512 << PADDING_SETTORI
        self.run_metadati = _arrotonda(self.tag_size << (self.log2_interleave - self.log2_spb), padding) // 512
        if self.settori_dati == 0 or self.settori_dati % self.settori_per_blocco:
            raise ErroreIntegrita(f"dimensione dei dati dm-integrity non valida ({self.settori_dati} settori)")
        ultimo = self.settori_dati - self.settori_per_blocco
        area, off = ultimo >> self.log2_interleave, ultimo & (self.interleave - 1)
        fine = (self.settori_iniziali + area * (self.interleave + self.run_metadati) + self.run_metadati + off
                + self.settori_per_blocco) * 512
        if fine > lunghezza:
            raise ErroreIntegrita(f"i dati dm-integrity dichiarati finiscono a {fine} byte ma il segmento ne ha {lunghezza}: "
                                  f"immagine troncata?")
        self.dimensione = self.settori_dati * 512
        self.blocchi_totali = self.settori_dati // self.settori_per_blocco
        self.lunghezza = lunghezza
        self.avvisi: list[str] = []
        if self.flag & FLAG_RICALCOLO:
            self.avvisi.append("dm-integrity: ricalcolo dei tag in corso (flag recalculating nel superblocco): i blocchi "
                               "oltre il punto raggiunto possono avere tag non validi")
        self.stato_giornale, self.voci_giornale, self._sovrascritture = self._analizza_giornale()

    # ---- giornale
    def _analizza_giornale(self) -> tuple[str, int, dict]:
        """Riproduce la selezione del kernel (replay_journal): restituisce (stato, n. voci riprodotte, {blocco: (dati, tag)})."""
        if self.sezioni_giornale == 0:
            return "assente", 0, {}
        ss, n_sez = self.settori_sezione, self.sezioni_giornale
        self._f.seek(self._off + SB_SETTORI * 512)
        g = self._f.read(n_sez * ss * 512)
        if len(g) < n_sez * ss * 512:
            raise ErroreIntegrita("giornale dm-integrity troncato (immagine incompleta)")

        def id_atteso(i, j, k):
            return ID_COMMIT[k] ^ (((i << 32) ^ j) & _M64)

        def voce(i, n):
            pos = (i * ss + n % GIORNALE_SETTORI_BLOCCO) * 512 + (n // GIORNALE_SETTORI_BLOCCO) * self.dim_voce
            return pos

        def inutilizzata(i, n):
            return struct.unpack_from("<I", g, voce(i, n) + 4)[0] == 0xFFFFFFFF

        usati = [False] * 4
        ultima_sezione = [0] * 4
        vuoto = True
        for i in range(n_sez):
            for j in range(ss):
                cid = struct.unpack_from("<Q", g, (i * ss + j) * 512 + 504)[0]
                k = next((k for k in range(4) if id_atteso(i, j, k) == cid), -1)
                if k < 0:
                    return "non riconosciuto (modalità bitmap o giornale danneggiato): nessuna voce riprodotta", 0, {}
                usati[k] = True
                ultima_sezione[k] = i
            if vuoto and any(not inutilizzata(i, n) for n in range(self.voci_per_sezione)):
                vuoto = False
        if not usati[3]:
            libero = 3
            while libero and not usati[libero - 1]:
                libero -= 1
        else:
            libero = next((k for k in range(4) if not usati[k]), None)
            if libero is None:
                return "non riconosciuto (identificativi di commit incoerenti): nessuna voce riprodotta", 0, {}
        ultimo_usato = (libero + 3) % 4
        voluto = (ultimo_usato + 3) % 4
        if not usati[voluto] and usati[(voluto + 3) % 4]:
            vuoto = True
        inizio = ultima_sezione[ultimo_usato] + 1
        if inizio >= n_sez:
            voluto = (voluto + 1) % 4
            inizio -= n_sez
        i, da_riprodurre = inizio, 0
        while da_riprodurre < n_sez:
            if any(struct.unpack_from("<Q", g, (i * ss + j) * 512 + 504)[0] != id_atteso(i, j, voluto) for j in range(ss)):
                break                       # sezione scritta a metà o di un'altra generazione: non si riproduce
            da_riprodurre += 1
            i += 1
            if i >= n_sez:
                voluto = (voluto + 1) % 4
                i -= n_sez
        if vuoto:
            return "vuoto (tutte le voci inutilizzate)", 0, {}
        sovr: dict = {}
        voci = 0
        spb = self.settori_per_blocco
        for s in range(da_riprodurre):
            i = (inizio + s) % n_sez
            for n in range(self.voci_per_sezione):
                if inutilizzata(i, n):
                    continue
                p = voce(i, n)
                settore = struct.unpack_from("<Q", g, p)[0]
                settore &= ~(spb - 1)
                if settore >= self.settori_dati:
                    continue
                ultimi = struct.unpack_from(f"<{spb}Q", g, p + 8)
                tag = g[p + 8 + 8 * spb:p + 8 + 8 * spb + self.tag_size]
                dati = bytearray()
                for k in range(spb):
                    base = (i * ss + GIORNALE_SETTORI_BLOCCO + n * spb + k) * 512
                    dati += g[base:base + 504] + struct.pack("<Q", ultimi[k])
                sovr[settore >> self.log2_spb] = (bytes(dati), bytes(tag))
                voci += 1
        return f"{voci} voci riprodotte in {da_riprodurre} sezioni" if voci else "vuoto (nessuna voce valida)", voci, sovr

    # ---- lettura
    def blocchi(self, primo: int, n: int) -> tuple[bytes, list[bytes]]:
        """I `n` blocchi logici da `primo`: (dati concatenati, lista dei tag). Applica le voci del giornale."""
        if primo < 0 or primo + n > self.blocchi_totali:
            raise ErroreIntegrita("lettura oltre la fine del dispositivo dm-integrity")
        dati, tag = [], []
        b, restanti = primo, n
        while restanti:
            settore = b << self.log2_spb
            area, off = settore >> self.log2_interleave, settore & (self.interleave - 1)
            k = min(restanti, (self.interleave - off) >> self.log2_spb)
            inizio_area = self.settori_iniziali + area * (self.interleave + self.run_metadati)
            self._f.seek(self._off + (inizio_area + self.run_metadati + off) * 512)
            d = self._f.read(k * self.dim_blocco)
            self._f.seek(self._off + inizio_area * 512 + (off >> self.log2_spb) * self.tag_size)
            t = self._f.read(k * self.tag_size)
            if len(d) < k * self.dim_blocco or len(t) < k * self.tag_size:
                raise ErroreIntegrita("l'immagine finisce prima della fine dei dati dm-integrity (troncata?)")
            dati.append(d)
            tag.extend(t[i * self.tag_size:(i + 1) * self.tag_size] for i in range(k))
            b += k
            restanti -= k
        dati_b = b"".join(dati)
        if self._sovrascritture:
            dati_b = bytearray(dati_b)
            for i in range(n):
                s = self._sovrascritture.get(primo + i)
                if s:
                    dati_b[i * self.dim_blocco:(i + 1) * self.dim_blocco] = s[0]
                    tag[i] = s[1]
            dati_b = bytes(dati_b)
        return dati_b, tag


class _VerificaHmac:
    """authenc(hmac(H), cifrario): tag = HMAC(chiave, settore_LE64 || IV || cifrato)."""
    tag_iv = False

    def __init__(self, hash_: str, chiave: bytes, cifrario: "cifrari.CifrarioSettori", iv_tweak: int):
        self._h, self._k, self._c, self._tw = hash_, chiave, cifrario, iv_tweak
        self.dim = hashlib.new(hash_).digest_size

    def controlla(self, settore: int, cifrato: bytes, tag: bytes, dim_settore: int) -> bool:
        iv = self._c.iv(self._tw + settore)
        calcolato = hmac.digest(self._k, struct.pack("<Q", settore) + iv + cifrato, self._h)
        return hmac.compare_digest(calcolato, tag[:self.dim])

    def decifra(self, dati: bytes, primo_settore: int, dim_settore: int) -> bytes:
        return self._c.decifra(dati, self._tw + primo_settore, dim_settore)


class _VerificaGcm:
    """gcm(aes) con nonce casuale salvato nel tag: sul disco `tag(16) || nonce(12)`."""
    tag_iv = True
    dim = 28

    def __init__(self, chiave: bytes):
        if len(chiave) not in (16, 24, 32):
            raise ErroreIntegrita(f"chiave AES-GCM di {len(chiave)} byte non valida")
        self._k = chiave

    def controlla_e_decifra(self, settore: int, cifrato: bytes, tag: bytes) -> tuple[bytes, bool]:
        from cryptography.exceptions import InvalidTag
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        nonce = tag[16:28]
        d = Cipher(algorithms.AES(self._k), modes.GCM(nonce)).decryptor()
        d.authenticate_additional_data(struct.pack("<Q", settore) + nonce)
        chiaro = d.update(cifrato)
        try:
            d.finalize_with_tag(tag[:16])
            return chiaro, True
        except InvalidTag:
            return chiaro, False


class LettoreIntegrita:
    """Legge in flusso un volume LUKS2 con integrità, decifrato, con la stessa interfaccia di LettoreLuks2
    (get_size, read_buffer, close). Conta i blocchi con tag errato: `statistiche` (dizionario) e `avvisi_finali()`."""

    def __init__(self, disp: DispositivoIntegrity, dim_settore: int, verifica, rigoroso: bool = False):
        if dim_settore != disp.dim_blocco:
            raise ErroreIntegrita(f"sector_size LUKS2 ({dim_settore}) diverso dal blocco dm-integrity "
                                  f"({disp.dim_blocco}): configurazione non supportata")
        if disp.tag_size < verifica.dim:
            raise ErroreIntegrita(f"i tag dm-integrity ({disp.tag_size} byte) sono più corti di quelli del cifrario "
                                  f"AEAD ({verifica.dim} byte)")
        self._d, self._ds, self._v, self._rig = disp, dim_settore, verifica, rigoroso
        self.dimensione = disp.dimensione
        self._pos = 0                       # in blocchi
        self._resto = b""
        self.statistiche = {"tag_size": disp.tag_size, "dimensione_blocco": dim_settore, "versione_dm_integrity": disp.versione,
                            "giornale": disp.stato_giornale, "voci_giornale_riprodotte": disp.voci_giornale,
                            "blocchi_totali": disp.blocchi_totali,
                            "blocchi_verificati": 0, "blocchi_errati": 0, "blocchi_mai_scritti": 0,
                            "primi_errati_byte": []}

    def get_size(self) -> int:
        return self.dimensione

    def avvisi_finali(self) -> list[str]:
        s = self.statistiche
        avvisi = []
        if s["blocchi_errati"]:
            avvisi.append(
                f"INTEGRITÀ: {s['blocchi_errati']} blocchi su {s['blocchi_totali']} hanno il tag dm-integrity/AEAD NON valido "
                f"({s['blocchi_mai_scritti']} sono interamente a zero con tag a zero: mai scritti, volume non azzerato alla creazione; "
                f"gli altri sono alterati o corrotti); primi offset nel volume decifrato: "
                f"{', '.join(map(str, s['primi_errati_byte']))}. I dati di quei blocchi sono stati comunque scritti nel raw: "
                f"NON sono autenticati, il kernel li rifiuterebbe con errore di I/O.")
        return avvisi

    def read_buffer(self, n: int) -> bytes:
        n = min(n, self.dimensione - self._pos * self._ds + len(self._resto))
        d = self._d
        while len(self._resto) < n:
            blocchi = max((n - len(self._resto)) // self._ds, 1)
            blocchi = min(blocchi, 2048, d.blocchi_totali - self._pos)     # n è già limitato alla fine: almeno 1
            cifrato, tag = d.blocchi(self._pos, blocchi)
            primo_settore = self._pos * d.settori_per_blocco
            self._resto += self._decifra(cifrato, tag, primo_settore)
            self._pos += blocchi
        dati, self._resto = self._resto[:n], self._resto[n:]
        return dati

    def _decifra(self, cifrato: bytes, tag: list[bytes], primo_settore: int) -> bytes:
        v, ds, s = self._v, self._ds, self.statistiche
        passo = self._d.settori_per_blocco
        esiti = []
        if v.tag_iv:
            chiaro = []
            for i in range(len(tag)):
                c, ok = v.controlla_e_decifra(primo_settore + i * passo, cifrato[i * ds:(i + 1) * ds], tag[i])
                chiaro.append(c)
                esiti.append(ok)
            chiaro = b"".join(chiaro)
        else:
            esiti = [v.controlla(primo_settore + i * passo, cifrato[i * ds:(i + 1) * ds], tag[i], ds) for i in range(len(tag))]
            chiaro = v.decifra(cifrato, primo_settore, ds)
        for i, ok in enumerate(esiti):
            s["blocchi_verificati"] += 1
            if ok:
                continue
            s["blocchi_errati"] += 1
            if not any(cifrato[i * ds:(i + 1) * ds]) and not any(tag[i]):
                s["blocchi_mai_scritti"] += 1
            byte = (primo_settore + i * passo) * 512
            if len(s["primi_errati_byte"]) < MAX_ERRORI_ELENCATI:
                s["primi_errati_byte"].append(byte)
            if self._rig:
                raise ErroreIntegrita(f"tag di integrità non valido al blocco che inizia al byte {byte} del volume decifrato "
                                      f"(--integrita-rigorosa): blocco alterato o mai scritto")
        return chiaro

    def close(self) -> None:
        pass


def lunghezza_chiave_integrita(tipo) -> int:
    """Byte della chiave di integrità in coda alla chiave del volume: 0 per aead, la dimensione dell'hash per hmac(H)."""
    tipo = str(tipo)
    if tipo == "aead":
        return 0
    if tipo.startswith("hmac(") and tipo.endswith(")"):
        if tipo[5:-1] not in ("sha1", "sha256", "sha512"):
            raise ErroreIntegrita(f"hash HMAC {tipo[5:-1]!r} non supportato (ammessi: sha1, sha256, sha512)")
        return hashlib.new(tipo[5:-1]).digest_size
    raise ErroreIntegrita(f"tipo di integrità {tipo!r} non supportato (ammessi: hmac(sha1|sha256|sha512), aead con aes-gcm-random)")


def crea_verifica(spec_integrita: str, spec_cifrario: str, chiave_volume: bytes, iv_tweak: int):
    """(verifica, cifrario dati) per la combinazione LUKS2 `integrity.type` + `encryption`; ErroreIntegrita se non supportata."""
    tipo = str(spec_integrita)
    n_int = lunghezza_chiave_integrita(tipo)
    if tipo == "aead":
        if spec_cifrario != "aes-gcm-random":
            raise ErroreIntegrita(f"integrità aead con il cifrario {spec_cifrario!r} non supportata (ammesso: aes-gcm-random)")
        return _VerificaGcm(chiave_volume), None
    if len(chiave_volume) <= n_int:
        raise ErroreIntegrita("la chiave del volume è troppo corta per contenere la chiave di integrità")
    try:
        c = cifrari.CifrarioSettori(spec_cifrario, chiave_volume[:-n_int])
    except cifrari.ErroreCifrario as e:
        raise ErroreIntegrita(str(e)) from None
    return _VerificaHmac(tipo[5:-1], chiave_volume[-n_int:], c, iv_tweak), c
