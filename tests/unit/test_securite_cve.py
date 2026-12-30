# SPDX-License-Identifier: AGPL-3.0-or-later
"""Page Sécurité du socle commun dans kstore : CVE des deux images (socle et kstore), droits, accord réseau, import hors
ligne, alerte, ligne « Socle » lue dans le moteur root, coupure automatique de l'administration."""
import json
import time

import pytest
from ksocle import cve
from outils_admin import adm, audit, client, compte, connecte, jeton

from kstore import administration, scelles
from kstore.api import agent, db

BASE = {'openssl': {'CVE-2026-0001': {'description': 'faille <b>x</b>', 'releases': {'trixie': {
            'status': 'resolved', 'fixed_version': '3.5.9', 'urgency': 'high'}}}},
        'samba': {'CVE-2026-0002': {'description': 'faille samba', 'releases': {'trixie': {
            'status': 'open', 'urgency': 'high'}}}}}


@pytest.fixture()
def env(base_vide, monkeypatch):
    """Inventaire simulé (openssl dans le socle, smbclient dans l'image de kstore), moteur simulé ; accès réseau = échec."""
    monkeypatch.setattr(cve, 'inventaire_dpkg', lambda *a: [cve.paquet('debian', 'libssl3t64', '3.5.1', 'openssl', '3.5.1', 'dpkg')])
    monkeypatch.setattr(cve, 'inventaire_image', lambda *a: [cve.paquet('debian', 'smbclient', '4.22.1', 'samba', '4.22.1', 'dpkg')])
    monkeypatch.setattr(cve, 'release_systeme', lambda *a: 'trixie')

    def moteur(op, args=None, actor='', timeout=0, **_k):
        return {'actif': True, 'deux_images': {'images': [{'couche': 'socle', 'version': '0.0.2'},
                                                          {'couche': 'appli', 'version': '1.9.13'}]}} if op == 'socle.etat' else {}
    monkeypatch.setattr(agent, 'call', moteur)
    compte()
    c = connecte()
    c.s = adm().securite
    monkeypatch.setattr(c.s.client, 'telecharger', lambda *a, **k: pytest.fail('accès réseau sans accord'))
    return c


def importer(c, corps):
    return c.post('/api/v1/security/import', content=corps, headers={'X-Nom-Fichier': 'debian.json'})


def test_import_controle_image_et_alerte(env):
    r = importer(env, json.dumps(BASE).encode())
    assert r.status_code == 200, r.text
    env.s.en_cours = False                      # la tâche de fond est finie avec la requête du client de test
    env.s.controler('import')
    d = env.get('/api/v1/security').json()
    par = {c['id']: c for c in d['resultat']['constats']}
    assert par['CVE-2026-0001']['images'] == ['socle'] and par['CVE-2026-0002']['images'] == ['appli']
    assert d['resultat']['en_ligne'] is False and d['bases']['debian']['mode'] == 'importee'
    adm().alertes.messages = lambda: 0
    adm().alertes.tour()
    p = [x for x in env.get('/api/v1/alerts').json()['problemes'] if x['code'] == 'securite.cve']
    assert len(p) == 1 and 'CVE-2026-0001' in json.dumps(p) and p[0]['niveau'] in ('warn', 'crit')
    assert audit('security.new_cve') and audit('security.import')


def test_accord_reseau_desactive_par_defaut_et_audite(env):
    assert env.get('/api/v1/security').json()['reglages']['actif'] is False
    assert env.put('/api/v1/security/settings', json={'debian_url': 'http://127.0.0.1/x'}).status_code == 422
    r = env.put('/api/v1/security/settings', json={'actif': True})
    assert r.status_code == 200 and r.json()['reglages']['consenti_par'] == 'kstore-admin'
    assert [x['object'] for x in audit('security.consent')] == ['on']


def test_droits(env):
    for role in ('reader', 'operator'):
        compte(nom=f'{role}-exemple', role=role)
        c = connecte(nom=f'{role}-exemple')
        # liste des failles : à partir de l'opérateur
        assert c.get('/api/v1/security').status_code == (403 if role == 'reader' else 200)
        assert c.put('/api/v1/security/settings', json={'actif': True}).status_code == 403
        assert c.post('/api/v1/security/check').status_code == (403 if role == 'reader' else 202)
        assert importer(c, b'{}').status_code == 403
        assert c.delete('/api/v1/security/import/debian').status_code == 403
        assert c.put('/api/v1/security/cutoff', json={'active': False}).status_code == 403
    v = client(entete=False).get('/api/v1/security', headers={'Authorization': 'Bearer ' + jeton('vsphere')})
    assert v.status_code == 403 and client().get('/api/v1/security').status_code == 401


def test_controle_manuel_limite_et_fichier_illisible(env, monkeypatch):
    monkeypatch.setattr(env.s, 'controler', lambda *a: None)
    assert env.post('/api/v1/security/check').status_code == 202
    env.s.en_cours = False
    assert env.post('/api/v1/security/check').status_code == 429
    assert importer(env, b'pas du json').status_code == 422
    assert env.delete('/api/v1/security/import/autre').status_code == 404


def test_ligne_socle_a_jour_en_retard_ancienne(env, monkeypatch):
    monkeypatch.setattr(scelles, 'actif', lambda: True)
    lire = lambda: env.get('/api/v1/security').json()['socle']  # noqa: E731
    assert lire()['etat'] == 'inconnu'
    administration.noter_recherche({'cible': '0.0.3:1.9.14', 'erreur': None})
    s = lire()
    assert (s['version'], s['publiee'], s['etat']) == ('0.0.2', '0.0.3', 'en_retard')
    administration.noter_recherche({'courante': '0.0.2:1.9.13', 'publication': {'date': time.time() - 86400}})
    assert lire()['etat'] == 'a_jour'
    # miroir figé (A-4) : « à jour » d'après une publication de plus de 90 jours n'est plus dit « à jour »
    administration.noter_recherche({'courante': '0.0.2:1.9.13', 'publication': {'date': time.time() - 200 * 86400}})
    assert lire()['etat'] == 'ancienne'
    administration.noter_recherche({'cible': '9.9.9:1.0.0', 'erreur': 'liste absente'})
    assert db.get_setting('socle_publie')['version'] == '0.0.2'


def test_recherche_de_mise_a_jour_notee(env, monkeypatch):
    monkeypatch.setattr(agent, 'http', lambda *a, **k: {'cible': '0.0.4:1.9.15', 'etapes': []})
    assert env.post('/api/socle/maj/verifier', json={}).status_code == 200
    assert db.get_setting('socle_publie')['version'] == '0.0.4'


def test_absence_de_faille_jamais_affirmee_sans_comparaison(env):
    """Sans base de failles (réglage d'usine) : la page reçoit une couverture incomplète et écrit « — », jamais « 0 »."""
    env.s.controler('manuel')
    r = env.get('/api/v1/security').json()['resultat']
    assert r['constats'] == [] and r['couverture']['compares'] == 0 and r['couverture']['complete'] is False
    assert any('Debian' in e['detail'] for e in r['erreurs'])
