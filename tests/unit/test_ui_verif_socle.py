# SPDX-License-Identifier: AGPL-3.0-or-later
"""Champs d'API ajoutés pour l'interface (2026-12-28) :
- page Haute disponibilité, contrôle de la réplication : avancement d'une vérification en ligne (/proc/drbd), état des
  ressources, nœud porteur de la configuration, dernière vérification lancée depuis ce nœud ;
- page Système immuable : disque de données écarté au démarrage faute de jeton de liaison (donnees.refuse) ;
- alertes du socle « clé de signature absente » et « enregistrement en échec » : titres FR / EN."""
import json

import pytest

from kstore import socle_kstore
from kstore.agent import ha, server

# mineur 10 : ressource A de kstore (ha.MINORS)
PROC_VERIF = """version: 8.4.11 (api:1/proto:86-101)
srcversion: 0123456789ABCDEF0123456

 10: cs:VerifyS ro:Primary/Secondary ds:UpToDate/UpToDate C r-----
    ns:0 nr:0 dw:0 dr:1203456 al:0 bm:0 lo:0 pe:12 ua:0 ap:0 ep:1 wo:f oos:128
\t[===>................] verified: 23.4% (2456/10240)M
\tfinish: 0:12:34 speed: 61,440 (61,440) want: 0 K/sec
"""
PROC_A_JOUR = """version: 8.4.11 (api:1/proto:86-101)

 10: cs:Connected ro:Primary/Secondary ds:UpToDate/UpToDate C r-----
    ns:0 nr:0 dw:0 dr:1203456 al:0 bm:0 lo:0 pe:0 ua:0 ap:0 ep:1 wo:f oos:0
"""
CONF = {'cluster': 'cl-test', 'node': 'kstore-01a', 'peer': 'kstore-01b'}


@pytest.fixture
def banc(tmp_path, monkeypatch):
    b = {'proc': PROC_A_JOUR, 'cmd': []}
    monkeypatch.setattr(ha, 'DRBD_VERIF', str(tmp_path / 'drbd-verif.json'))
    monkeypatch.setattr(ha, 'VERIF_DERNIERE', str(tmp_path / 'derniere.json'))
    monkeypatch.setattr(ha, 'PAIR_VU', str(tmp_path / 'pair.json'))
    monkeypatch.setattr(ha, 'conf', lambda: dict(CONF))
    monkeypatch.setattr(ha, 'porteur', lambda: True)
    monkeypatch.setattr(ha, 'log', lambda m: None)
    vrai_read = ha.read
    monkeypatch.setattr(ha, 'read', lambda p, *a: b['proc'] if p == '/proc/drbd' else vrai_read(p, *a))

    class P:
        returncode, stdout, stderr = 0, '', ''
    monkeypatch.setattr(ha, 'run', lambda argv, **k: (b['cmd'].append(argv), P())[1])
    b['t'] = tmp_path
    return b


# ------------------------------------------------------------------------------------------- avancement
def test_avancement_lu_dans_proc_drbd(banc):
    banc['proc'] = PROC_VERIF
    d = ha.drbd()
    assert d['cs'] == 'VerifyS' and d['verif_pct'] == 23.4 and d['finish'] == '0:12:34' and d['oos_kib'] == 128
    assert 'sync' not in d                                   # une vérification n'est pas une resynchronisation
    i = ha.drbd_verif_info()
    assert i['en_cours'] == [ha.RES] and i['avancement'] == {ha.RES: {'pct': 23.4, 'fin': '0:12:34'}}
    assert i['etats'][ha.RES] == {'cs': 'VerifyS', 'disk': 'UpToDate', 'peer_disk': 'UpToDate'}
    assert i['porteur'] is True


def test_sans_verification_pas_d_avancement(banc):
    i = ha.drbd_verif_info()
    assert i['en_cours'] == [] and i['avancement'] == {} and i['derniere'] is None
    assert 'verif_pct' not in ha.drbd()


# ------------------------------------------------------------------------------------------- dernière vérification
def test_derniere_verification_gardee_au_lancement(banc):
    (banc['t'] / 'drbd-verif.json').write_text('{"alg": "sha256"}')
    r = ha.drbd_verifier('alice (admin)')
    assert ['drbdadm', 'verify', ha.RES] in banc['cmd']
    d = r['derniere']
    assert d['par'] == 'alice (admin)' and d['ressources'] == [ha.RES] and isinstance(d['t'], int)
    assert json.loads((banc['t'] / 'derniere.json').read_text())['ressources'] == [ha.RES]


def test_derniere_verification_illisible_ignoree(banc):
    for contenu in ('pas du json', '[]', '{"t": "hier"}'):
        (banc['t'] / 'derniere.json').write_text(contenu)
        assert ha.verif_derniere() is None
    (banc['t'] / 'derniere.json').write_text(json.dumps({'t': 1798500000, 'par': 'x' * 500, 'ressources': ['kha', 7]}))
    d = ha.verif_derniere()
    assert d['t'] == 1798500000 and len(d['par']) == 120 and d['ressources'] == ['kha']


def test_refus_au_lancement_ne_date_rien(banc):
    from kstore.agent.plan import PlanError
    with pytest.raises(PlanError, match='non réglée'):
        ha.drbd_verifier('alice (admin)')
    assert not (banc['t'] / 'derniere.json').exists()


# ------------------------------------------------------------------------------------------- disque de données refusé
class _Socle:
    def __init__(self, etat):
        self._e = etat

    def etat_initramfs(self):
        if isinstance(self._e, Exception):
            raise self._e
        return self._e


def test_disque_de_donnees_refuse_rendu_par_l_etat():
    assert server._socle_donnees_refuse(_Socle({'donnees_refuse': '/dev/sdb1', 'donnees': ''})) == '/dev/sdb1'
    assert server._socle_donnees_refuse(_Socle({'donnees': '/dev/sdb1', 'donnees_jeton': '1'})) is None
    assert server._socle_donnees_refuse(_Socle({'donnees_refuse': ''})) is None
    assert server._socle_donnees_refuse(_Socle(OSError('illisible'))) is None


def test_peripherique_refuse_inattendu_non_rendu():
    for dev in ('sdb1', '/dev/sdb1 <b>', '/dev/' + 'x' * 80, '/etc/passwd'):
        assert server._socle_donnees_refuse(_Socle({'donnees_refuse': dev})) is None


def test_l_etat_du_socle_porte_le_champ():
    import inspect
    assert "e['donnees']['refuse'] = _socle_donnees_refuse(sk)" in inspect.getsource(server._socle_etat)


# ------------------------------------------------------------------------------------------- titres des alertes
def test_alertes_du_socle_ont_un_titre_fr_et_en(monkeypatch):
    from kstore.agent import alertes
    vues = []
    monkeypatch.setattr(alertes, 'signaler', lambda cle, titre, detail='', niveau='danger', **k: vues.append((cle, titre, niveau)))
    socle_kstore.alerte('socle-config-cle', 'danger', 'clé absente')
    socle_kstore.alerte('socle-config-enregistrement', 'danger', 'échec')
    assert vues[0] == ('socle-config-cle', {'fr': 'Clé de signature de la configuration absente',
                                            'en': 'Configuration signing key missing'}, 'danger')
    assert vues[1] == ('socle-config-enregistrement', {'fr': 'Enregistrement de la configuration en échec',
                                                       'en': 'Configuration could not be saved'}, 'danger')


# ------------------------------------------------------------------------------------------- configuration invérifiable
class _SocleDemarrage:
    """Socle simulé pour appliquer_demarrage : config_courante rend ce qu'on lui donne, les alertes sont gardées."""
    def __init__(self, cc):
        self.cc, self.alertes = cc, []

    def config_courante(self):
        return dict(self.cc)

    def alerte(self, code, niveau, message):
        self.alertes.append((code, niveau, message))


def _demarrer(monkeypatch, tmp_path, cc):
    s = _SocleDemarrage(cc)
    monkeypatch.setattr(socle_kstore, 'socle', lambda: s)
    monkeypatch.setattr(socle_kstore, 'RAPPORT', str(tmp_path / 'rapport.json'))
    monkeypatch.setattr(socle_kstore, '_ecrire', lambda p, t, mode=0o644: open(p, 'w', encoding='utf-8').write(t))
    return s, socle_kstore.appliquer_demarrage()


def test_disque_de_donnees_absent_n_est_pas_une_signature_fausse(monkeypatch, tmp_path):
    s, r = _demarrer(monkeypatch, tmp_path, {'n': None, 'refusees': [3, 2, 1], 'indisponible': True})
    assert r['indisponible'] is True and r['version'] is None and 'invérifiable' in r['detail']
    assert [a[0] for a in s.alertes] == ['socle-config-indisponible']
    assert 'ne peut pas être vérifiée' in s.alertes[0][2] and 'modifiée' not in s.alertes[0][2]
    assert json.loads((tmp_path / 'rapport.json').read_text())['indisponible'] is True


def test_copie_du_socle_sans_le_champ_reste_compatible(monkeypatch, tmp_path):
    s, r = _demarrer(monkeypatch, tmp_path, {'n': None, 'refusees': [], 'cle_absente': False})
    assert r['indisponible'] is False and s.alertes == [] and 'aucune configuration enregistrée' in r['detail']


def test_cle_absente_l_emporte_et_signature_fausse_reste_dite(monkeypatch, tmp_path):
    s, r = _demarrer(monkeypatch, tmp_path, {'n': None, 'refusees': [2], 'cle_absente': True, 'indisponible': True})
    assert [a[0] for a in s.alertes] == ['socle-config-cle']
    s, r = _demarrer(monkeypatch, tmp_path, {'n': None, 'refusees': [2]})
    assert [a[0] for a in s.alertes] == ['socle-config-refusee'] and 'signature fausse' in s.alertes[0][2]


def test_alerte_configuration_inverifiable_a_un_titre(monkeypatch):
    from kstore.agent import alertes
    vues = []
    monkeypatch.setattr(alertes, 'signaler', lambda cle, titre, detail='', niveau='danger', **k: vues.append((cle, titre)))
    socle_kstore.alerte('socle-config-indisponible', 'danger', 'x')
    assert vues == [('socle-config-indisponible', {'fr': 'Configuration signée invérifiable : disque de données absent ou refusé',
                                                    'en': 'Signed configuration cannot be verified: data disk missing or rejected'})]
