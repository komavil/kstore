# SPDX-License-Identifier: AGPL-3.0-or-later
"""Revue de sécurité (N3-7, reportée de kastel 0.6.0 en 1.9.1) : la restauration d'un .kbak remplace la base, donc
la table audit_event ; le journal d'audit de la machine (tout ce qui s'est passé depuis la sauvegarde) était perdu.
Il est maintenant copié, avant la restauration, dans un dossier de root hors du périmètre des sauvegardes, et
l'entrée « appbackup.restore » de la base restaurée y renvoie."""
import hashlib
import json
import os
import sqlite3
import stat

import publiee_1_9_12 as publiee
import pytest
from outils_admin import audit
from ksocle.admin import audit as chaine

from kstore import administration
from kstore import appbackup as kb
from kstore.agent import appbackup as agent_ab
from kstore.api import appbackup as api_ab
from kstore.api import db


@pytest.fixture(params=['1.9.12', 'commune'])
def journal(request, base_vide):
    """Machine en 1.9.12 (base écrite par son code) ou en administration commune : (base, écrire une entrée, fermer, chaîne)."""
    if request.param == '1.9.12':
        publiee.ouvrir(str(base_vide / 'var'))
        yield str(base_vide / 'var' / 'kstore.db'), publiee.db.audit, publiee.fermer, 'prev_hash', 'hash'
        publiee.fermer()
    else:
        yield db.DB, db.audit, administration.fermer, 'prec', 'empreinte'


def test_journal_copie_dans_l_ordre_avec_la_chaine(journal, tmp_path):
    base, ecrire, _f, prec_, empreinte = journal
    for i in range(3):
        ecrire('adm-exemple (admin)', '192.0.2.10', 'share.remove', f'partage-{i}', {'n': i})
    dossier = str(tmp_path / 'agent' / 'appbackup-audit')
    r = kb.audit_conserver(base, dossier, maintenant=1_800_000_000)
    assert r['evenements'] == 3 and r['dernier_id'] == 3
    assert r['fichier'] == f'{dossier}/audit-20270115T080000Z.jsonl'
    assert stat.S_IMODE(os.stat(dossier).st_mode) == 0o700 and stat.S_IMODE(os.stat(r['fichier']).st_mode) == 0o600
    brut = open(r['fichier'], 'rb').read()
    assert hashlib.sha256(brut).hexdigest() == r['sha256']
    lignes = [json.loads(x) for x in brut.decode().splitlines()]
    assert [x.get('object') or x['objet'] for x in lignes] == ['partage-0', 'partage-1', 'partage-2']
    # la chaîne d'empreintes est gardée telle quelle : vérifiable hors de la base
    prec = '0' * 64
    for x in lignes:
        calcul = publiee.db._h(prec, x) if empreinte == 'hash' else chaine._empreinte(prec, x)
        assert x[prec_] == prec and calcul == x[empreinte]
        prec = x[empreinte]
    assert r['dernier_hash'] == prec
    assert not [x for x in os.listdir(dossier) if x.startswith('.kstore-')]     # aucun fichier temporaire laissé


def test_sans_base_ou_sans_table(tmp_path):
    assert kb.audit_conserver(str(tmp_path / 'absente.db'), str(tmp_path / 'd')) is None
    vide = str(tmp_path / 'vide.db')
    sqlite3.connect(vide).execute('CREATE TABLE autre (x)').connection.close()
    assert kb.audit_conserver(vide, str(tmp_path / 'd')) is None
    assert not os.path.exists(tmp_path / 'd')


def test_rotation(journal, tmp_path):
    base, ecrire = journal[:2]
    ecrire('a', '-', 'x')
    dossier = str(tmp_path / 'd')
    for i in range(5):
        kb.audit_conserver(base, dossier, gardes=3, maintenant=1_800_000_000 + i)
    assert sorted(os.listdir(dossier)) == [f'audit-20270115T08000{i}Z.jsonl' for i in (2, 3, 4)]


def test_dossier_hors_sauvegarde_et_hors_nettoyage_de_la_restauration():
    rel = agent_ab.AUDIT_AVANT.lstrip('/') + '/audit-20270115T080000Z.jsonl'
    assert kb._exclu(rel)                              # ni sauvegardé, ni retiré quand l'arbre est repris
    assert agent_ab.AUDIT_AVANT.startswith('/var/lib/kstore-agent/')     # dossier du moteur (root), pas du service


def test_restauration_copie_le_journal_avant_de_remplacer_la_base(journal, tmp_path, monkeypatch):
    base, ecrire, fermer = journal[:3]
    ecrire('adm-exemple (admin)', '192.0.2.10', 'user.remove', 'alice')
    ecrire('adm-exemple (admin)', '192.0.2.10', 'appbackup.restore.request', 'vieille.kbak')
    fermer()
    for nom, val in (('STAGE', 'stage.kbak'), ('STAGE_PASS', 'stage.pass'), ('STAGE_OPTS', 'stage.json'),
                     ('RAPPORT', 'rapport.json'), ('AUDIT_AVANT', 'agent/appbackup-audit'), ('LOCAL', 'local')):
        monkeypatch.setattr(agent_ab, nom, str(tmp_path / val))
    monkeypatch.setattr(agent_ab, 'BASE', base)
    (tmp_path / 'stage.kbak').write_bytes(b'x')
    (tmp_path / 'stage.pass').write_text('phrase')
    (tmp_path / 'stage.json').write_text(json.dumps({'actor': 'adm-exemple (admin)', 'source': 'vieille.kbak'}))
    ordre = []
    monkeypatch.setattr(kb, 'ouvrir', lambda data, phrase, version: {'manifest': {'kstore': {'extra': {'services': {
        'rsyslog.service': {'enabled': 'disabled', 'active': 'inactive'}}}}}, 'membres': {}})
    commandes = []

    def restaurer(o, racine, reseau=False, cluster=None):
        ordre.append(('restauration', sorted(os.listdir(tmp_path / 'agent' / 'appbackup-audit'))))
        os.unlink(base)                                # la base de la machine est remplacée
        return {'ecrits': 1, 'retires': [], 'reseau_ignore': []}
    monkeypatch.setattr(kb, 'restaurer_fichiers', restaurer)
    monkeypatch.setattr(agent_ab, '_systemctl', lambda *a, **k: commandes.append(a) or type('P', (), {'returncode': 0})())
    monkeypatch.setattr(agent_ab, '_comptes_restaurer', lambda *a: None)
    monkeypatch.setattr(agent_ab, 'run', lambda *a, **k: type('P', (), {'returncode': 0})())
    monkeypatch.setattr(agent_ab, 'read', lambda *a, **k: '')
    monkeypatch.setattr(agent_ab, '_dossier', lambda d: None)
    monkeypatch.setattr(agent_ab, '_kstore_ids', lambda: (os.getuid(), os.getgid()))
    monkeypatch.setattr(agent_ab, 'write_atomic',
                        lambda p, texte, mode=0o644, owner=None: open(p, 'w').write(texte))
    from kstore import cli
    monkeypatch.setattr(cli, 'banniere', lambda: None)
    rapport = agent_ab.appliquer_restauration()
    assert rapport['ok'], rapport
    assert ('stop', 'syslog.socket', 'rsyslog.service') in commandes       # la prise seule tomberait en échec
    assert len(ordre) == 1 and len(ordre[0][1]) == 1   # le journal existait déjà quand la base a été remplacée
    avant = rapport['audit_before']
    assert avant['evenements'] == 2 and avant['dernier_id'] == 2
    lignes = [json.loads(x) for x in open(avant['fichier'])]
    assert [x.get('op') or x['action'] for x in lignes] == ['user.remove', 'appbackup.restore.request']
    assert json.load(open(tmp_path / 'rapport.json'))['audit_before']['sha256'] == avant['sha256']


def test_base_illisible_signalee_a_l_appelant(tmp_path):
    mauvaise = tmp_path / 'kstore.db'
    mauvaise.write_bytes(b'pas une base sqlite' * 100)
    with pytest.raises(sqlite3.Error):
        kb.audit_conserver(str(mauvaise), str(tmp_path / 'd'))


def test_entree_d_audit_de_la_base_restauree_renvoie_au_journal(base_vide, tmp_path, monkeypatch):
    monkeypatch.setattr(api_ab, 'racine', lambda: str(tmp_path / 'local'))
    os.makedirs(tmp_path / 'local')
    ref = {'fichier': '/var/lib/kstore-agent/appbackup-audit/audit-20270115T080000Z.jsonl', 'evenements': 2,
           'dernier_id': 2, 'dernier_hash': 'ab' * 32, 'sha256': 'cd' * 32}
    with open(tmp_path / 'local' / 'restauration.json', 'w') as f:
        json.dump({'ts': 1, 'ok': True, 'errors': [], 'audit_pending': True, 'audit_before': ref,
                   'opts': {'actor': 'adm-exemple (admin)', 'source': 'vieille.kbak'}, 'header': {}}, f)
    api_ab.audit_apres_restauration()
    rows = audit('appbackup.restore')
    assert len(rows) == 1 and json.loads(rows[0]['detail'])['journal_avant'] == ref
