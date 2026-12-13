"""copie_shadow — apre le copie shadow (VSS) di un volume NTFS dentro un'immagine, senza montare nulla.

Serve a `copie-shadow.py` dell'orchestratore. Moduli compilati richiesti (ruote precompilate per CPython
3.11-3.14, vedi CONTRATTO-PARSER.md § 6): `libewf-python` (pyewf, solo per gli E01), `libvshadow-python`
(pyvshadow) e `pytsk3`. Gli import sono pigri: importare questo modulo non richiede nulla; lo script che lo
usa dichiara le dipendenze con PEP 723.

    with VolumeShadow(percorso_immagine, settore_inizio) as vs:
        for c in vs.copie():                       # numero, identificativo, creata_utc, dimensione
            copia = vs.apri(c["numero"])
            for voce in copia.voci():              # dizionari con le colonne di `sorgente`
                ...
            for blocco in copia.flusso(voce["_indirizzo"], voce["_tipo_attr"], voce["_id_attr"]):
                ...

Tutto è in sola lettura. Il contenuto dei file si legge solo come flusso di byte: decidere se si può scrivere
su disco spetta a chi chiama (`immagine.classifica`), come per il volume vivo.

Formati d'immagine: E01 (e sue segmentazioni), raw e VMDK (VMware, anche monolithicSparse). Altri contenitori
(VHD/VHDX, QCOW2...) non sono gestiti.

Adattamento del settore di avvio di riserva. libvshadow cerca la copia di riserva del settore di avvio NTFS
subito dopo l'ultimo settore dichiarato dal volume; se la partizione è più grande del volume (spazio dopo la
fine di NTFS) lì ci sono zeri e la libreria rifiuta il volume. In quel solo caso (lettura di 512 byte, tutti
zero, esattamente in quella posizione) si restituisce il settore di avvio primario. È lo stesso adattamento
usato a mano nelle prove di gara.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Iterator

import tempo

_TIPO_DATI = 0x80        # $DATA
_TIPO_INDICE = 0x90      # $INDEX_ROOT


class ErroreShadow(Exception):
    """Immagine o copia shadow non apribile."""


class _Grezza:
    """Un'immagine raw vista con l'interfaccia minima di pyewf.handle."""

    def __init__(self, percorso: str):
        self._f = open(percorso, "rb")
        self._dim = os.path.getsize(percorso)

    def seek(self, o):
        self._f.seek(o)

    def read(self, n):
        return self._f.read(n)

    def get_media_size(self):
        return self._dim

    def close(self):
        self._f.close()


class _Vmdk:
    """Un VMDK di VMware visto con l'interfaccia minima di pyewf.handle (monolithicSparse o a più estensioni)."""

    def __init__(self, percorso: str):
        try:
            import pyvmdk
        except ImportError as e:
            raise ErroreShadow(f"manca {e.name}: lanciare lo script con `uv run` (dipendenza libvmdk-python)") from e
        self._h = pyvmdk.handle()
        self._h.open(percorso)
        self._h.open_extent_data_files()      # apre i file di estensione indicati dal descrittore (qui lo stesso file)
        self._dim = self._h.get_media_size()

    def seek(self, o):
        self._h.seek_offset(o, os.SEEK_SET)

    def read(self, n):
        return self._h.read_buffer(n)

    def get_media_size(self):
        return self._dim

    def close(self):
        self._h.close()


class _Partizione:
    """La partizione vista come oggetto-file per libvshadow."""

    def __init__(self, h, scostamento: int):
        self.h, self.off, self.pos = h, scostamento, 0

    def seek(self, o, w=0):
        self.pos = o if w == 0 else (self.pos + o if w == 1 else self.h.get_media_size() - self.off + o)

    def tell(self):
        return self.pos

    def read(self, size):
        self.h.seek(self.off + self.pos)
        d = self.h.read(size)
        if size == 512 and self.pos > 0 and d == bytes(512):           # vedi l'adattamento nel docstring del modulo
            self.h.seek(self.off)
            b0 = self.h.read(512)
            fine = int.from_bytes(b0[0x28:0x30], "little") * 512
            if self.pos in (fine, fine + 512):
                d = b0
        self.pos += len(d)
        return d

    def get_offset(self):
        return self.pos

    def get_size(self):
        return self.h.get_media_size() - self.off


class VolumeShadow:
    """Il volume NTFS di una partizione, con le sue copie shadow."""

    def __init__(self, percorso_immagine: str | os.PathLike, settore_inizio: int, byte_settore: int = 512):
        try:
            import pyvshadow
        except ImportError as e:
            raise ErroreShadow(f"manca {e.name}: lanciare lo script con `uv run` (dipendenza libvshadow-python)") from e
        percorso = str(Path(percorso_immagine).expanduser())
        if not os.path.isfile(percorso):
            raise ErroreShadow(f"immagine non trovata: {percorso}")
        if percorso.lower().endswith((".e01", ".ex01", ".s01", ".l01")):
            try:
                import pyewf
            except ImportError as e:
                raise ErroreShadow(f"manca {e.name}: lanciare lo script con `uv run` (dipendenza libewf-python)") from e
            self._h = pyewf.handle()
            self._h.open(pyewf.glob(percorso))
        elif percorso.lower().endswith((".dd", ".raw", ".img", ".bin", ".001")):
            self._h = _Grezza(percorso)
        elif percorso.lower().endswith(".vmdk"):
            self._h = _Vmdk(percorso)
        else:
            raise ErroreShadow(f"formato d'immagine non gestito per le copie shadow: {Path(percorso).suffix} (E01, raw o VMDK)")
        self._vol = pyvshadow.volume()
        try:
            self._vol.open_file_object(_Partizione(self._h, settore_inizio * byte_settore))
        except Exception as e:
            self._h.close()
            raise ErroreShadow(f"nessun volume con copie shadow al settore {settore_inizio}: {e}") from e

    def __enter__(self) -> "VolumeShadow":
        return self

    def __exit__(self, *exc) -> None:
        self.chiudi()

    def chiudi(self) -> None:
        try:
            self._vol.close()
        except Exception:
            pass
        try:
            self._h.close()
        except Exception:
            pass

    @property
    def n_copie(self) -> int:
        return self._vol.number_of_stores

    def copie(self) -> list[dict]:
        """Le copie in ordine di libvshadow (la 1 è la più vecchia): numero, identificativo, creata_utc, dimensione."""
        elenco = []
        for i in range(self._vol.number_of_stores):
            st = self._vol.get_store(i)
            creata = tempo.da_datetime(st.creation_time)         # libvshadow dà un datetime in UTC senza fuso
            elenco.append({"numero": i + 1, "identificativo": str(st.identifier),
                           "creata_utc": creata.iso if creata else None, "dimensione": st.size})
        return elenco

    def apri(self, numero: int) -> "CopiaShadow":
        if not 1 <= numero <= self._vol.number_of_stores:
            raise ErroreShadow(f"copia shadow {numero} inesistente: le copie sono {self._vol.number_of_stores}")
        return CopiaShadow(self._vol.get_store(numero - 1), numero)


class CopiaShadow:
    """Il file system NTFS di una copia shadow, in sola lettura (via pytsk3)."""

    def __init__(self, store, numero: int):
        try:
            import pytsk3
        except ImportError as e:
            raise ErroreShadow(f"manca {e.name}: lanciare lo script con `uv run` (dipendenza pytsk3)") from e
        self._t = pytsk3
        self.numero = numero

        class _Img(pytsk3.Img_Info):
            def __init__(self, st):
                self.st = st
                super().__init__(url="", type=pytsk3.TSK_IMG_TYPE_EXTERNAL)

            def close(self):
                pass

            def read(self, off, size):
                self.st.seek(off)
                return self.st.read(size)

            def get_size(self):
                return self.st.size

        self._store = store
        self._img = _Img(store)
        self.fs = pytsk3.FS_Info(self._img)

    # ---- elenco
    def voci(self, ads: bool = True) -> Iterator[dict]:
        """Ogni nome del file system (come `fls -r`: anche i nomi cancellati e gli orfani), come dizionario
        con le colonne di `sorgente` (tipo, percorso, voce, voce_mft, dimensione, cancellato, orfano e le
        quattro date $STANDARD_INFORMATION al secondo) più `_indirizzo`, `_tipo_attr`, `_id_attr`.

        Con `ads` anche i flussi alternativi con nome (tipo 'ads', percorso 'file:flusso').
        `voce_mft` è nella forma Sleuth Kit VOCE-TIPO-ID del flusso principale (128 = dati, 144 = indice).
        Le date $FILE_NAME non sono disponibili da qui: le colonne fn_* restano vuote.
        """
        t = self._t
        DIR = t.TSK_FS_META_TYPE_DIR
        viste: set[int] = set()
        pila = [(self.fs.open_dir("/"), "")]
        while pila:
            cartella, prefisso = pila.pop()
            for e in cartella:
                nome_b = e.info.name.name
                if nome_b in (b".", b".."):
                    continue
                nome = nome_b.decode("utf-8", "replace")
                m = e.info.meta
                percorso = prefisso + nome
                nome_cancellato = bool(e.info.name.flags & t.TSK_FS_NAME_FLAG_UNALLOC)
                if m is None:
                    yield {"tipo": "file", "percorso": percorso, "voce": None, "voce_mft": f"?-{percorso}", "dimensione": None,
                           "cancellato": 1 if nome_cancellato else 0, "orfano": int(percorso.startswith("$OrphanFiles/")),
                           "_indirizzo": None, "_tipo_attr": None, "_id_attr": None}
                    continue
                voce_cancellata = bool(m.flags & t.TSK_FS_META_FLAG_UNALLOC)
                cancellato = 0
                if nome_cancellato:
                    cancellato = 2 if not voce_cancellata else 1       # nome non allocato ma voce riassegnata a un altro file
                e_cartella = m.type == DIR
                attributi = []
                try:
                    for a in e:
                        attributi.append((a.info.type, a.info.id, a.info.name, a.info.size))
                except Exception:
                    pass
                principale = None
                for tipo_attr, id_attr, nome_attr, dim in attributi:
                    if nome_attr is None and tipo_attr == (_TIPO_INDICE if e_cartella else _TIPO_DATI):
                        principale = (tipo_attr, id_attr, dim)
                        break
                if principale is None and e_cartella:
                    for tipo_attr, id_attr, nome_attr, dim in attributi:
                        if tipo_attr == _TIPO_INDICE:
                            principale = (tipo_attr, id_attr, dim)
                            break
                tipo_attr, id_attr = (principale[0], principale[1]) if principale else (None, None)
                voce_mft = f"{m.addr}-{tipo_attr}-{id_attr}" if principale else str(m.addr)
                yield {
                    "tipo": "cartella" if e_cartella else "file", "percorso": percorso, "voce": m.addr, "voce_mft": voce_mft,
                    "dimensione": m.size, "cancellato": cancellato, "orfano": int(percorso.startswith("$OrphanFiles/")),
                    "creato_utc": tempo.epoch_a_iso_secondi(m.crtime), "modificato_utc": tempo.epoch_a_iso_secondi(m.mtime),
                    "accesso_utc": tempo.epoch_a_iso_secondi(m.atime), "mft_modificato_utc": tempo.epoch_a_iso_secondi(m.ctime),
                    "_indirizzo": m.addr, "_tipo_attr": tipo_attr, "_id_attr": id_attr,
                }
                if ads and not e_cartella:
                    for tipo_attr2, id_attr2, nome_attr, dim in attributi:
                        if tipo_attr2 == _TIPO_DATI and nome_attr:
                            nome_flusso = nome_attr.decode("utf-8", "replace") if isinstance(nome_attr, bytes) else str(nome_attr)
                            yield {
                                "tipo": "ads", "percorso": f"{percorso}:{nome_flusso}", "voce": m.addr,
                                "voce_mft": f"{m.addr}-{tipo_attr2}-{id_attr2}", "dimensione": dim, "cancellato": cancellato,
                                "orfano": int(percorso.startswith("$OrphanFiles/")),
                                "creato_utc": tempo.epoch_a_iso_secondi(m.crtime), "modificato_utc": tempo.epoch_a_iso_secondi(m.mtime),
                                "accesso_utc": tempo.epoch_a_iso_secondi(m.atime), "mft_modificato_utc": tempo.epoch_a_iso_secondi(m.ctime),
                                "_indirizzo": m.addr, "_tipo_attr": tipo_attr2, "_id_attr": id_attr2,
                            }
                if e_cartella and m.addr not in viste and nome_b not in (b".", b".."):
                    viste.add(m.addr)
                    try:
                        pila.append((e.as_directory(), percorso + "/"))
                    except Exception:
                        pass

    # ---- lettura
    def flusso(self, indirizzo: int, tipo_attr: int | None = None, id_attr: int | None = None,
               blocco: int = 1 << 20) -> Iterator[bytes]:
        """Il contenuto di un flusso come blocchi di byte (al più `blocco` ciascuno). Senza tipo e id, il $DATA principale."""
        f = self.fs.open_meta(inode=indirizzo)
        scelto = None
        for a in f:
            if tipo_attr is not None and (a.info.type, a.info.id) == (tipo_attr, id_attr):
                scelto = a
                break
            if tipo_attr is None and a.info.type == _TIPO_DATI and a.info.name is None:
                scelto = a
                break
        if scelto is None:
            raise ErroreShadow(f"voce {indirizzo}: flusso {tipo_attr}-{id_attr} non trovato")
        dimensione = scelto.info.size
        tipo, ident = scelto.info.type, scelto.info.id
        letti = 0
        while letti < dimensione:
            d = f.read_random(letti, min(blocco, dimensione - letti), tipo, ident)
            if not d:
                break
            letti += len(d)
            yield d
        if letti != dimensione:
            raise ErroreShadow(f"voce {indirizzo}: letti {letti} byte su {dimensione}")
