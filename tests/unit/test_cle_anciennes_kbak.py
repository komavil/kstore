# SPDX-License-Identifier: AGPL-3.0-or-later
"""Anciennes sauvegardes .kbak qui contiennent la clé du cluster : ce que vaut une vieille clé restaurée après un
renouvellement, recherche et suppression guidées (kstore/agent/appbackup.py), routes de l'API."""
import datetime
import json
import os
import unittest.mock as um

import pytest

from kstore import __version__, clecluster
from kstore import appbackup as kb
from kstore.agent import appbackup as ab
from kstore.agent import hacle
from kstore.agent.plan import PlanError
from tests.unit.test_cle_cluster_kbak import (AUTRE, CLE, CLE_TEMOIN, PHRASE, RES, ecrire, lire, noeud, sauvegarde,
                                              sauvegarde_ancienne)

HOTE = 'kstore-01a'


# ------------------------------------------------------------------------------------------- restauration après renouvellement
def test_ancienne_sauvegarde_ne_remet_jamais_la_vieille_cle(tmp_path):
    o = kb.ouvrir(sauvegarde_ancienne(noeud(tmp_path / 'src')), PHRASE, __version__)
    dst = noeud(tmp_path / 'dst', cle=AUTRE)            # même nœud, clé renouvelée depuis
    plan = kb.plan_cluster(o, *kb.cles_machine(dst))
    assert plan['format'] == 'ancien' and plan['noeud'] == 'non_repris' and plan['raison'] == 'autre_cle'
    assert 'autre clé' in kb.plan_note(plan)
    kb.restaurer_fichiers(o, dst, chown=False, cluster=plan)
    assert lire(dst, 'etc/kstore/ha.key') == AUTRE + '\n'
    assert lire(dst, 'etc/drbd.d/kstore.res') == RES.format(AUTRE)
    assert lire(dst, 'etc/kstore/autre.json')           # le reste est restauré


def test_ancienne_sauvegarde_meme_cle_restauree(tmp_path):
    o = kb.ouvrir(sauvegarde_ancienne(noeud(tmp_path / 'src')), PHRASE, __version__)
    dst = noeud(tmp_path / 'dst')
    plan = kb.plan_cluster(o, *kb.cles_machine(dst))
    assert plan['noeud'] == 'tel_quel'
    kb.restaurer_fichiers(o, dst, chown=False, cluster=plan)
    assert lire(dst, 'etc/kstore/ha.key') == CLE + '\n'


def test_ancienne_sauvegarde_du_temoin_garde_la_cle_locale(tmp_path):
    o = kb.ouvrir(sauvegarde_ancienne(noeud(tmp_path / 'src', temoin={'cl-w': CLE_TEMOIN})), PHRASE, __version__)
    dst = noeud(tmp_path / 'dst', temoin={'cl-w': AUTRE})
    kb.restaurer_fichiers(o, dst, chown=False, cluster=kb.plan_cluster(o, *kb.cles_machine(dst)))
    assert json.loads(lire(dst, 'etc/kstore/witness.json'))['clusters']['cl-w']['key'] == AUTRE


def test_sauvegarde_pendant_un_renouvellement_sans_aucune_cle(tmp_path):
    neuve = 'N' * 43
    src = noeud(tmp_path / 'src', temoin={'cl-w': CLE_TEMOIN})
    ecrire(src, 'etc/kstore/ha-cles.json', json.dumps({'phase': 'posee', 'id': '0' * 16, 'cle_nouvelle': neuve}))
    w = json.loads(lire(src, 'etc/kstore/witness.json'))
    w['clusters']['cl-w']['renouvellement'] = {'phase': 'posee', 'id': '1' * 16, 'cle_nouvelle': AUTRE}
    ecrire(src, 'etc/kstore/witness.json', json.dumps(w))
    o = kb.ouvrir(sauvegarde(src)[0], PHRASE, __version__)
    assert 'data/etc/kstore/ha-cles.json' not in o['membres']
    for nom, d in o['membres'].items():
        assert not any(k.encode() in d for k in (neuve, CLE, AUTRE, CLE_TEMOIN)), nom
    assert kb.cles_contenues(o) == set()


def test_etat_du_renouvellement_garde_a_la_restauration(tmp_path):
    o = kb.ouvrir(sauvegarde(noeud(tmp_path / 'src'))[0], PHRASE, __version__)
    dst = noeud(tmp_path / 'dst')
    ecrire(dst, 'etc/kstore/ha-cles.json', '{"phase": null, "revoquees": ["x"]}')
    kb.restaurer_fichiers(o, dst, chown=False, cluster=kb.plan_cluster(o, *kb.cles_machine(dst)))
    assert 'revoquees' in lire(dst, 'etc/kstore/ha-cles.json')      # la mémoire des clés retirées n'est pas perdue


def test_cles_contenues_partout_ou_elles_etaient(tmp_path):
    o = kb.ouvrir(sauvegarde_ancienne(noeud(tmp_path / 'a', temoin={'w': CLE_TEMOIN})), PHRASE, __version__)
    assert kb.cles_contenues(o) == {CLE, CLE_TEMOIN}
    o['membres'].pop('data/etc/kstore/ha.key')
    assert CLE in kb.cles_contenues(o)                  # par les ressources DRBD
    ecrire(tmp_path / 'b', 'etc/kstore/autre.json', '{}')
    assert kb.cles_contenues(kb.ouvrir(sauvegarde(str(tmp_path / 'b'), {'enabled': False})[0], PHRASE, __version__)) == set()


# ------------------------------------------------------------------------------------------- recherche, suppression
@pytest.fixture
def banc(tmp_path, monkeypatch):
    dist, cop, av = tmp_path / 'nas', tmp_path / 'copies', tmp_path / 'avant'
    for d in (dist, cop, av):
        d.mkdir()
    etat = {'alertes': [], 'cles': (AUTRE.encode(), {}), 'phrase': PHRASE, 'panne': False}

    class Dest:
        def __init__(self, d, secret):
            self.id = d['id']

        def lister(self):
            if etat['panne']:
                raise PlanError('serveur injoignable')
            out = []
            for n in os.listdir(dist):
                m = kb.NOM_RE.match(n)
                if m:
                    out.append({'name': n, 'size': os.path.getsize(dist / n), 'host': m['host'], 'date': m['date'],
                                'app_version': m['v']})
            return out

        def lire(self, nom, local, plafond=0):
            open(local, 'wb').write((dist / nom).read_bytes())

        def supprimer(self, nom):
            os.unlink(dist / nom)
    monkeypatch.setattr(ab, '_Dest', Dest)
    monkeypatch.setattr(ab, 'COPIES', str(cop))
    monkeypatch.setattr(ab, 'AVANT', str(av))
    monkeypatch.setattr(ab, 'ANCIENNES', str(tmp_path / 'anciennes.json'))
    monkeypatch.setattr(ab, 'SECRETS', str(tmp_path / 'secrets'))
    (tmp_path / 'secrets').write_text('')
    monkeypatch.setattr(ab, '_secrets_lire', lambda: {'passphrase': etat['phrase']})
    monkeypatch.setattr(ab, 'config', lambda: {'destinations': [{'id': 'nas', 'enabled': True}]})
    monkeypatch.setattr(ab, '_cles_locales', lambda: etat['cles'])
    monkeypatch.setattr(ab, 'log', lambda m: None)
    vrai_makedirs, vrai_tmp = os.makedirs, ab.tempfile.TemporaryDirectory
    monkeypatch.setattr(ab.os, 'makedirs', lambda p, *a, **k: None if str(p).startswith('/run') else vrai_makedirs(p, *a, **k))
    monkeypatch.setattr(ab.tempfile, 'TemporaryDirectory', lambda prefix=None, dir=None: vrai_tmp(prefix=prefix, dir=tmp_path))
    monkeypatch.setattr(hacle, 'revoquees', lambda: [clecluster.revoquee(CLE)])
    from kstore.agent import alertes
    monkeypatch.setattr(alertes, 'signaler', lambda k, t, d, n: etat['alertes'].append((k, n, d)))
    monkeypatch.setattr(alertes, 'lever', lambda k: etat['alertes'].append((k, None, '')))
    avec = sauvegarde_ancienne(noeud(tmp_path / 'src'))
    ecrire(tmp_path / 'seul', 'etc/kstore/autre.json', '{}')
    sans = sauvegarde_ancienne(str(tmp_path / 'seul'))

    def neuve(date, v='1.9.13', hote=HOTE):
        """Sauvegarde sans clé, en-tête conforme au nom qu'elle portera."""
        d = datetime.datetime.strptime(date, '%Y%m%d-%H%M%S')
        return kb.creer(PHRASE, str(tmp_path / 'seul'), {'version': v, 'host': hote, 'created': d.isoformat() + '+01:00'},
                        {'accounts': [], 'services': {}, 'ha': {'enabled': False}})[0]

    def poser(dossier, date, v, data=avec, hote=HOTE, app='kstore'):
        n = f'{app}-{hote}-{date}-v{v}.kbak'
        (dossier / n).write_bytes(data)
        return n
    etat.update(neuve=neuve, poser=poser, dist=dist, cop=cop, av=av, avec=avec, sans=sans)
    return etat


def chercher(**a):
    r = ab.anciennes_chercher(a)
    return {(f['lieu'], f['name']): f for f in r['fichiers']}, r


def test_recherche_dit_ce_que_contient_chaque_sauvegarde(banc):
    p, nas = banc['poser'], banc['dist']
    v = p(nas, '20261201-020000', '1.9.5')
    s = p(nas, '20261202-020000', '1.9.5', banc['sans'])
    n = p(nas, '20261228-020000', '1.9.13', banc['neuve']('20261228-020000'))
    autre_appli = p(nas, '20261201-020000', '1.0.0', app='kyslog')
    loc, av = p(banc['cop'], '20261130-020000', '1.9.4'), p(banc['av'], '20261129-020000', '1.9.4')
    f, r = chercher()
    assert (f['nas', v]['verdict'], f['nas', v]['cle'], f['nas', v]['remplacee']) == ('contient', 'retiree', True)
    assert f['nas', s]['verdict'] == 'saine' and f['nas', n]['verdict'] == 'saine'
    assert ('nas', autre_appli) not in f
    # une sauvegarde saine sur la destination ne remplace pas une copie locale
    assert f['@local', loc]['remplacee'] is False and f['@avant-restauration', av]['verdict'] == 'contient'
    assert CLE not in json.dumps(r) and CLE not in open(ab.ANCIENNES).read()
    assert banc['alertes'][-1][:2] == ('appbackup-anciennes', 'warn')
    assert sorted(os.listdir(nas)) == sorted([v, s, n, autre_appli])       # rien n'est supprimé


def test_phrase_inconnue_probable_puis_phrase_donnee(banc):
    v = banc['poser'](banc['dist'], '20261201-020000', '1.9.5')
    banc['phrase'] = 'une-autre-phrase'
    assert chercher()[0]['nas', v]['verdict'] == 'probable'
    assert chercher(passphrase=PHRASE)[0]['nas', v]['verdict'] == 'contient'


def test_cle_encore_en_service_signalee(banc):
    banc['cles'] = (CLE.encode(), {})
    v = banc['poser'](banc['dist'], '20261201-020000', '1.9.5')
    assert chercher()[0]['nas', v]['cle'] == 'en_service'


def test_suppression_seulement_de_ce_qui_a_ete_trouve(banc):
    p, nas = banc['poser'], banc['dist']
    v, s = p(nas, '20261201-020000', '1.9.5'), p(nas, '20261202-020000', '1.9.5', banc['sans'])
    n = p(nas, '20261228-020000', '1.9.13', banc['neuve']('20261228-020000'))
    with pytest.raises(PlanError, match='refaire d\'abord la recherche'):
        ab.anciennes_supprimer({'fichiers': [{'lieu': 'nas', 'name': v}]})
    chercher()
    for mauvais in ({'lieu': 'nas', 'name': n}, {'lieu': 'nas', 'name': s}, {'lieu': '@local', 'name': v},
                    {'lieu': 'nas', 'name': '../' + v}, 'x'):
        with pytest.raises(PlanError, match='absent de la dernière recherche'):
            ab.anciennes_supprimer({'fichiers': [{'lieu': 'nas', 'name': v}, mauvais]})
    assert v in os.listdir(nas)                         # un refus ne supprime rien
    for vide in ([], None, 'x'):
        with pytest.raises(PlanError):
            ab.anciennes_supprimer({'fichiers': vide})
    r = ab.anciennes_supprimer({'fichiers': [{'lieu': 'nas', 'name': v}]})
    assert r == {'supprimes': [{'lieu': 'nas', 'name': v}], 'erreurs': []}
    assert sorted(os.listdir(nas)) == sorted([s, n]) and banc['alertes'][-1] == ('appbackup-anciennes', None, '')


def test_pas_encore_refaite_refusee_sauf_accord(banc):
    v = banc['poser'](banc['cop'], '20261201-020000', '1.9.5')
    chercher()
    x = {'fichiers': [{'lieu': '@local', 'name': v}]}
    with pytest.raises(PlanError, match='la refaire d\'abord'):
        ab.anciennes_supprimer(x)
    with pytest.raises(PlanError):
        ab.anciennes_supprimer(dict(x, sans_remplacement='oui'))
    ab.anciennes_supprimer(dict(x, sans_remplacement=True))
    assert os.listdir(banc['cop']) == []


def test_fichier_change_depuis_la_recherche_garde(banc):
    p, nas = banc['poser'], banc['dist']
    v = p(nas, '20261201-020000', '1.9.5')
    p(nas, '20261228-020000', '1.9.13', banc['neuve']('20261228-020000'))
    chercher()
    (nas / v).write_bytes(b'autre contenu')
    r = ab.anciennes_supprimer({'fichiers': [{'lieu': 'nas', 'name': v}]})
    assert r['supprimes'] == [] and 'modifié' in r['erreurs'][0]['erreur'] and v in os.listdir(nas)


def test_recherche_perimee_refusee(banc):
    v = banc['poser'](banc['dist'], '20261201-020000', '1.9.5')
    chercher()
    d = json.load(open(ab.ANCIENNES))
    d['t'] -= 3601
    json.dump(d, open(ab.ANCIENNES, 'w'))
    with pytest.raises(PlanError, match='refaire d\'abord la recherche'):
        ab.anciennes_supprimer({'fichiers': [{'lieu': 'nas', 'name': v}], 'sans_remplacement': True})


def test_destination_injoignable_dite(banc):
    banc['panne'] = True
    f, r = chercher()
    assert r['erreurs'] == [{'lieu': 'nas', 'erreur': 'serveur injoignable'}] and f == {}


def test_alerte_apres_sauvegarde_seulement_sur_une_machine_de_cluster(banc):
    vieux = [{'name': 'kstore-a-20261201-020000-v1.9.5.kbak', 'size': 1, 'app_version': '1.9.5'},
             {'name': 'kyslog-a-20261201-020000-v1.0.0.kbak', 'size': 1, 'app_version': '1.0.0'},
             {'name': 'kstore-a-20261228-020000-v1.9.13.kbak', 'size': 1, 'app_version': '1.9.13'}]
    s = ab._suspectes('nas', vieux)
    assert s == [('nas', vieux[0]['name'])]
    ab._alerter_anciennes(s)
    assert banc['alertes'][-1][1] == 'warn'
    banc['cles'] = (None, {})
    ab._alerter_anciennes(s)
    assert banc['alertes'][-1][1] is None


def test_aucune_suppression_automatique():
    """La tâche planifiée et la ligne de commande n'appellent jamais la suppression des anciennes sauvegardes."""
    import kstore
    racine = os.path.dirname(kstore.__file__)
    ou = []
    for d, _, fs in os.walk(racine):
        for f in fs:
            if f.endswith('.py') and 'anciennes_supprimer' in open(os.path.join(d, f), encoding='utf-8').read():
                ou.append(os.path.relpath(os.path.join(d, f), racine))
    assert sorted(ou) == ['agent/appbackup.py', 'agent/server.py', 'api/appbackup.py', 'voie.py']      # voie.py : la compte seulement comme travail


# ------------------------------------------------------------------------------------------- API
@pytest.fixture
def client(monkeypatch, base_vide):
    from outils_admin import adm, compte, connecte

    from kstore import administration
    from kstore.api import appbackup as api_ab
    from kstore.api import auth, main
    vu = {'audit': [], 'ctl': [], 'appel': [], 'reauth': [], 'erreur': None}
    compte(nom='adm-exemple')
    c = connecte(nom='adm-exemple')
    vu['lecteur'] = lambda: adm().stock.ecrire("UPDATE socle_comptes SET role='reader'")

    def ctl(op, args=None, timeout=0):
        vu['ctl'].append((op, args))
        if vu['erreur']:
            raise main.HTTPException(400, vu['erreur'])
        return {'id': '0' * 16, 'code': 'kcle1.SECRET', 'cluster': 'cl-test', 'pilote': {'id': '0' * 16, 'etat': 'fini'}}

    def appel(op, args, *a):
        vu['appel'].append((op, args))
        return {'supprimes': args.get('fichiers'), 'erreurs': []}
    monkeypatch.setattr(main, '_ha_ctl', ctl)

    def moteur(op, args=None, *a, **k):
        vu['moteur'].append((op, args))
        if op == 'ha.temoin_cle_etat' and args['cluster'] not in vu['temoin']:
            raise main.HTTPException(400, 'pas le témoin')
        return vu['noeud'] if op == 'ha.status' else 'JETON' if op == 'ha.jeton' else {'phase': 'posee', 'id': '0' * 16}
    vu.update(noeud={'enabled': True, 'cluster': 'cl-test'}, temoin=[], moteur=[], suivi=[], sessions=[])
    monkeypatch.setattr(main.agent, 'http', moteur)
    monkeypatch.setattr(main, '_cle_suivre_fin', lambda *a: vu['suivi'].append(a))
    monkeypatch.setattr(administration.Administration, 'renouveler_sessions', lambda *a: vu['sessions'].append(1))
    monkeypatch.setattr(api_ab, '_appel', appel)
    monkeypatch.setattr(api_ab.socket, 'gethostname', lambda: HOTE)
    monkeypatch.setattr(auth, 'require_reauth', lambda u, totp, jetons=True: vu['reauth'].append((totp, jetons)))
    monkeypatch.setattr(main.db, 'audit', lambda *a, **k: vu['audit'].append((a[2], a[4] if len(a) > 4 else None, k.get('result'))))
    c.vu = vu
    return c


@pytest.mark.parametrize('chemin,op,plus', [
    ('/api/ha/cle', 'cle_lancer', {}), ('/api/ha/cle/code', 'cle_code', {}),
    ('/api/ha/cle/accepter', 'cle_accepter', {'code': 'kcle1.SECRET'}), ('/api/ha/cle/annuler', 'cle_annuler', {}),
    ('/api/ha/cle/reprendre', 'cle_reprendre', {'exclure': ['kstore-01b']})])
def test_api_cle_confirmation_reauth_audit(client, chemin, op, plus):
    vu = client.vu
    r = client.post(chemin, json={'confirm': 'autre', 'totp': 'x', **plus})
    assert r.status_code == 400 and vu['ctl'] == [] and vu['reauth'] == [] and vu['audit'][-1][2] == 'refused'
    r = client.post(chemin, json={'confirm': 'cl-test', 'totp': 'mdp', 'certificat': True, **plus})
    assert r.status_code == 200, r.text
    assert vu['reauth'] == [('mdp', False)]             # un jeton d'API ne suffit jamais
    assert vu['ctl'][-1][0] == op and 'adm-exemple' in vu['ctl'][-1][1]['actor']
    assert vu['audit'][-1][0] == 'ha.' + op.replace('_', '.', 1)
    assert len(vu['sessions']) == (op in ('cle_lancer', 'cle_accepter'))       # autres sessions fermées
    assert len(vu['suivi']) == (op in ('cle_lancer', 'cle_reprendre'))
    vu['erreur'] = 'le nœud kstore-01b ne répond pas'
    assert client.post(chemin, json={'confirm': 'cl-test', 'totp': 'mdp', 'certificat': True, **plus}).status_code == 400
    assert vu['audit'][-1][2] == 'refused' and 'kstore-01b' in vu['audit'][-1][1]['refus']
    assert 'SECRET' not in json.dumps(vu['audit'])
    vu['lecteur']()
    assert client.post(chemin, json={'confirm': 'cl-test', 'totp': 'mdp', 'certificat': True, **plus}).status_code == 403


def test_api_reprendre_controle_la_liste(client):
    for ex in (None, [], 'b', [1], ['x' * 40], ['a', 'b', 'c', 'd']):
        assert client.post('/api/ha/cle/reprendre', json={'confirm': 'cl-test', 'exclure': ex}).status_code == 400
    assert client.vu['ctl'] == []


def test_api_suppression_des_anciennes(client):
    vu, f = client.vu, [{'lieu': 'nas', 'name': 'x'}]
    u = '/api/v1/appbackup/anciennes/supprimer'
    assert client.post(u, json={'confirm': 'autre', 'fichiers': f}).status_code == 400 and vu['appel'] == []
    assert vu['audit'][-1][2] == 'refused'
    assert client.post(u, json={'confirm': HOTE, 'fichiers': f, 'totp': 'mdp'}).status_code == 200
    assert vu['reauth'] == [('mdp', False)] and vu['appel'][-1][1] == {'fichiers': f, 'sans_remplacement': False}
    assert vu['audit'][-1][0] == 'appbackup.anciennes.supprimer' and vu['audit'][-1][1]['supprimes'] == f
    vu['lecteur']()
    assert client.post(u, json={'confirm': HOTE, 'fichiers': f}).status_code == 403


def test_operations_du_moteur():
    from kstore.agent import server
    for op in ('ha.cle_poser', 'ha.cle_activer', 'ha.cle_confirmer', 'ha.cle_annuler', 'ha.cle_adjust', 'ha.temoin_cle',
               'ha.temoin_accepter'):
        assert server.OPS[op][0] is True
    for op in ('ha.cle_etat', 'ha.temoin_cle_etat', 'appbackup.anciennes'):
        assert op in server.OPS


def test_api_code_colle_sur_la_machine_temoin(client):
    vu = client.vu
    vu.update(noeud={'enabled': False, 'temoin': {'clusters': {'cl-w': {}}}}, temoin=['cl-w'])
    x = {'confirm': 'cl-w', 'totp': 'mdp', 'certificat': True, 'code': 'kcle1.SECRET'}
    assert client.post('/api/ha/cle/accepter', json=dict(x, confirm='autre')).status_code == 400
    assert client.post('/api/ha/cle/accepter', json=x).status_code == 200
    assert vu['moteur'][-1] == ('ha.temoin_accepter', {'code': 'kcle1.SECRET', 'cluster': 'cl-w'}) and vu['ctl'] == []
    assert vu['reauth'] == [('mdp', False)] and 'SECRET' not in json.dumps(vu['audit'])
    assert client.post('/api/ha/cle', json=x).status_code == 400          # le témoin ne lance rien
    for code in (None, '', 3, 'x' * 2001):
        assert client.post('/api/ha/cle/accepter', json=dict(x, code=code)).status_code == 400


def test_api_jeton_d_appairage_reauthentifie(client):
    assert client.get('/api/ha/jeton').status_code == 405
    assert client.post('/api/ha/jeton', json={'totp': 'mdp'}).json() == {'jeton': 'JETON'}
    assert client.vu['reauth'] == [('mdp', False)] and 'JETON' not in json.dumps(client.vu['audit'])


def test_api_issue_inconnue_n_est_pas_un_refus(client, monkeypatch):
    from kstore.api import main

    def muet(*a, **k):
        raise main.HTTPException(503, 'démon arrêté')
    monkeypatch.setattr(main, '_ha_ctl', muet)
    assert client.post('/api/ha/cle', json={'confirm': 'cl-test', 'certificat': True}).status_code == 503
    assert client.vu['audit'][-1] == ('ha.cle.lancer', {'issue inconnue': 'démon arrêté'}, 'failed')


@pytest.mark.parametrize('chemin', ['/api/ha/cle', '/api/ha/cle/accepter'])
def test_api_certificat_a_verifier_avant_le_code(client, chemin):
    r = client.post(chemin, json={'confirm': 'cl-test', 'code': 'kcle1.SECRET'})
    assert r.status_code == 400 and 'certificat' in r.json()['detail']
    assert client.vu['ctl'] == [] and client.vu['sessions'] == []


@pytest.mark.parametrize('code', [400, 503])
def test_api_sessions_renouvelees_avant_le_geste_quelle_que_soit_l_issue(client, monkeypatch, code):
    """Une session fabriquée avec une ancienne sauvegarde lisait le code entre le lancement et le changement de clé."""
    from kstore import administration
    from kstore.api import main
    ordre = []

    def ctl(op, *a, **k):
        ordre.append(op)
        if op == 'cle_statut':
            return {'pilote': {'id': '1' * 16, 'etat': 'en_cours'}}
        raise main.HTTPException(code, 'non')

    def sessions(_adm, req, rep):
        ordre.append('sessions')
        rep.set_cookie('kstore', 'neuf')
    monkeypatch.setattr(main, '_ha_ctl', ctl)
    monkeypatch.setattr(administration.Administration, 'renouveler_sessions', sessions)
    r = client.post('/api/ha/cle', json={'confirm': 'cl-test', 'certificat': True})
    assert r.status_code == code and ordre[:2] == ['sessions', 'cle_lancer']
    assert 'neuf' in r.headers['set-cookie']                    # l'administrateur n'est pas déconnecté
    assert [x[2] for x in client.vu['suivi']] == (['1' * 16] if code == 503 else [])    # issue auditée quand même


def test_api_remplacer_un_noeud_refuse_un_jeton_d_api(client):
    client.post('/api/ha/remplacer', json={'totp': 'mdp'})
    assert client.vu['reauth'] == [('mdp', False)]


def test_suivi_une_seule_issue_par_renouvellement(monkeypatch):
    from kstore.api import main
    base, audits, fils = {}, [], []

    class Fil:
        def __init__(self, target, args, **k):
            fils.append(lambda: target(*args))

        def start(self):
            pass
    monkeypatch.setattr(main.db, 'set_setting', lambda k, v: base.update({k: v}))
    monkeypatch.setattr(main.db, 'get_setting', lambda k, d=None: base.get(k, d))
    monkeypatch.setattr(main.db, 'audit', lambda *a, **k: audits.append((a[4], k['result'])))
    monkeypatch.setattr(main.threading, 'Thread', Fil)
    monkeypatch.setattr(main, '_ha_ctl', lambda *a, **k: {'cluster': 'c', 'pilote': {'id': 'neuf', 'etat': 'fini'}})
    main._cle_suivre_fin('admin1', 'ip', 'vieux')
    main._cle_suivre_fin('admin1', 'ip', 'vieux')
    assert len(fils) == 1
    fils[0]()
    assert audits[0][1] == 'failed' and 'issue inconnue' in audits[0][0] and base[main.CLE_SUIVI] is None


def test_nfs_fichier_disparu_pendant_la_liste(nfs, monkeypatch):
    d, m, _ = nfs
    (m / 'sauvegardes' / NOM).write_bytes(b'x')
    vrai = os.listdir
    monkeypatch.setattr(ab.os, 'listdir', lambda p: vrai(p) + (['kstore-x-20261202-020000-v1.9.5.kbak'] if isinstance(p, int) else []))
    assert [f['name'] for f in d.lister()] == [NOM]


def test_dossier_renomme_sur_le_serveur_garde_l_alerte(nfs, banc, monkeypatch):
    d, m, _ = nfs
    monkeypatch.setattr(ab, '_Dest', lambda *a: d)
    (m / 'sauvegardes' / NOM).write_bytes(banc['avec'])
    avant = chercher()[1]
    os.rename(m / 'sauvegardes', m / 'ailleurs')
    n = len(banc['alertes'])
    r = chercher()[1]
    assert avant['fichiers'] and [f['name'] for f in r['fichiers']] == [f['name'] for f in avant['fichiers']]
    assert 'vérifier le chemin' in r['erreurs'][0]['erreur']
    assert all(a[1] is not None for a in banc['alertes'][n:])


def test_lecture_interrompue_ne_laisse_rien(monkeypatch, tmp_path):
    monkeypatch.setattr(ab, 'RECUS', str(tmp_path))
    monkeypatch.setattr(ab, '_dossier', lambda d: None)

    class D:
        def lire(self, nom, local):
            open(local, 'w').close()
            raise ab.DestError('plafond')
    monkeypatch.setattr(ab, '_dest', lambda a: D())
    with pytest.raises(ab.DestError):
        ab.dest_fetch({'name': NOM})
    assert os.listdir(tmp_path) == []


def test_demon_qui_ferme_sans_repondre(monkeypatch, tmp_path):
    import socket
    import threading
    from kstore.api import main
    s = socket.socket(socket.AF_UNIX)
    s.bind(str(tmp_path / 's'))
    s.listen(1)
    t = threading.Thread(target=lambda: s.accept()[0].close())
    t.start()
    monkeypatch.setattr(main, 'HA_CTL', str(tmp_path / 's'))
    with pytest.raises(main.HTTPException) as e:
        main._ha_ctl('cle_statut', timeout=5)
    t.join()
    s.close()
    assert e.value.status_code == 503


def test_issue_auditee_meme_apres_un_redemarrage_de_l_interface(monkeypatch):
    from kstore.api import main
    base, audits = {}, []
    monkeypatch.setattr(main.db, 'set_setting', lambda k, v: base.update({k: json.loads(json.dumps(v))}))
    monkeypatch.setattr(main.db, 'get_setting', lambda k, d=None: base.get(k, d))
    monkeypatch.setattr(main.db, 'audit', lambda *a, **k: audits.append((a[0], a[2], a[4], k['result'])))

    class Fil:
        def __init__(self, target, args, **k):
            self.f = lambda: target(*args)

        def start(self):
            fils.append(self.f)
    fils = []
    monkeypatch.setattr(main.threading, 'Thread', Fil)
    main._cle_suivre_fin('admin1', '192.0.2.1', '0' * 16)
    fils.clear()                                        # l'interface redémarre : le fil est perdu
    main._cle_reprendre_suivi()
    monkeypatch.setattr(main, '_ha_ctl', lambda *a, **k: {'cluster': 'cl-test', 'pilote': {'id': '0' * 16, 'etat': 'fini'}})
    fils[0]()
    assert audits[0][:2] == ('admin1', 'ha.cle.fin') and audits[0][3] == 'ok'
    main._cle_reprendre_suivi()
    assert len(fils) == 1                               # une seule fois


# ------------------------------------------------------------------------------------------- clé des sessions
def test_cle_des_sessions_jamais_sauvegardee_ni_restauree(tmp_path):
    src, dst = noeud(tmp_path / 'src'), noeud(tmp_path / 'dst')
    for d, k in ((src, 'K' * 64), (dst, 'L' * 64)):
        ecrire(d, 'var/lib/kstore/secrets/session.key', k)
    assert b'K' * 64 not in b''.join(kb.ouvrir(sauvegarde(src)[0], PHRASE, __version__)['membres'].values())
    # une sauvegarde d'avant la contient encore : ignorée, celle de la machine est gardée
    with um.patch.object(kb, 'EXCLUS', tuple(x for x in kb.EXCLUS if x != kb.CLE_SESSION)):
        o = kb.ouvrir(sauvegarde(src)[0], PHRASE, __version__)
    assert o['membres']['data/' + kb.CLE_SESSION] == b'K' * 64
    kb.restaurer_fichiers(o, dst, chown=False, cluster=kb.plan_cluster(o, *kb.cles_machine(dst)))
    assert lire(dst, kb.CLE_SESSION) == 'L' * 64


def test_renouveler_les_sessions_ne_garde_que_la_sienne(base_vide):
    from fastapi import Response
    from outils_admin import adm, client, compte, connecte, utilisateur
    compte()
    mienne, volee = connecte(), connecte()
    nom, rep = adm().appli.cookie, Response()
    requete = type('R', (), {'cookies': dict(mienne.cookies), 'url': type('U', (), {'scheme': 'https'})()})()
    adm().renouveler_sessions(requete, rep)
    assert volee.get('/api/me').status_code == 401 and mienne.get('/api/me').status_code == 401
    neuf = client()
    neuf.cookies.set(nom, rep.headers['set-cookie'].split(';')[0].split('=', 1)[1].strip('"'))
    assert neuf.get('/api/me').status_code == 200 and utilisateur(neuf).name == 'kstore-admin'


# ------------------------------------------------------------------------------------------- constats de la revue des sauvegardes
def test_remplacante_forgee_ou_vide_ne_compte_pas(banc):
    p, nas = banc['poser'], banc['dist']
    v = p(nas, '20261201-020000', '1.9.5')
    vide = p(nas, '20991231-235959', '9.9.9', b'')
    menteur = p(nas, '20991230-235959', '1.9.13', banc['neuve']('20261130-020000'))       # vraie, mais plus vieille
    autre = p(nas, '20261229-020000', '1.9.13', banc['neuve']('20261229-020000', hote='autre'))
    f, _ = chercher()
    assert f['nas', vide]['verdict'] == 'non_verifiee' and f['nas', menteur]['verdict'] == 'saine'
    assert f['nas', autre]['conforme'] is False and f['nas', v]['remplacee'] is False
    with pytest.raises(PlanError, match='la refaire d\'abord'):
        ab.anciennes_supprimer({'fichiers': [{'lieu': 'nas', 'name': v}]})
    with pytest.raises(PlanError, match='absent de la dernière recherche'):
        ab.anciennes_supprimer({'fichiers': [{'lieu': 'nas', 'name': vide}], 'sans_remplacement': True})


def test_ancienne_renommee_en_recente_reconnue(banc):
    v = banc['poser'](banc['dist'], '20261228-020000', '1.9.13')
    f, _ = chercher()
    assert f['nas', v]['verdict'] == 'contient' and banc['alertes'][-1][1] == 'warn'
    assert ab._suspectes('nas', [dict(f['nas', v], lieu=None)]) == [('nas', v)]


def test_destination_muette_garde_l_alerte_et_ce_qui_etait_connu(banc):
    v = banc['poser'](banc['dist'], '20261201-020000', '1.9.5')
    chercher()
    banc['panne'] = True
    f, r = chercher()
    assert f['nas', v]['verdict'] == 'contient' and r['erreurs'] and banc['alertes'][-1][1] == 'warn'
    n = len(banc['alertes'])
    ab._alerter_anciennes([], complet=False)
    assert len(banc['alertes']) == n                    # ni signalée, ni levée


def test_remplacante_disparue_avant_la_suppression(banc):
    p, nas = banc['poser'], banc['dist']
    v = p(nas, '20261201-020000', '1.9.5')
    n = p(nas, '20261228-020000', '1.9.13', banc['neuve']('20261228-020000'))
    chercher()
    os.unlink(nas / n)
    r = ab.anciennes_supprimer({'fichiers': [{'lieu': 'nas', 'name': v}]})
    assert r['supprimes'] == [] and 'plus là' in r['erreurs'][0]['erreur'] and os.listdir(nas) == [v]


def test_recherche_bornee(banc, monkeypatch):
    p, nas = banc['poser'], banc['dist']
    for j in range(1, 5):
        p(nas, f'2026120{j}-020000', '1.9.5')
    monkeypatch.setattr(ab, 'CHERCHER_FICHIERS', 2)
    f, r = chercher()
    assert sorted(x['verdict'] for x in f.values()) == ['contient', 'contient', 'probable', 'probable']
    assert len(r['erreurs']) == 1 and 'arrêtée après 2' in r['erreurs'][0]['erreur']
    monkeypatch.setattr(ab, 'CHERCHER_TAILLE', 10)
    assert {x['verdict'] for x in chercher()[0].values()} == {'probable'}


@pytest.fixture
def nfs(tmp_path, monkeypatch):
    m = tmp_path / 'montage'
    (m / 'sauvegardes').mkdir(parents=True)
    d = ab._Dest({'id': 'nas', 'type': 'nfs', 'path': 'sauvegardes', 'host': 'h', 'export': '/e', 'nfs_version': '4.2'}, None)
    monkeypatch.setattr(d, '_nfs_monter', lambda: str(m))
    monkeypatch.setattr(d, '_nfs_demonter', lambda x: None)
    return d, m, tmp_path


NOM = 'kstore-kstore-01a-20261201-020000-v1.9.5.kbak'


def test_nfs_ecrire_lister_lire_supprimer(nfs):
    d, m, t = nfs
    d.d['path'] = 'a/b'                                 # créé au besoin
    assert d.lister() == []
    (t / 'x').write_bytes(b'contenu')
    d.ecrire(str(t / 'x'), NOM)
    assert [(f['name'], f['size']) for f in d.lister()] == [(NOM, 7)]
    d.lire(NOM, str(t / 'y'))
    assert (t / 'y').read_bytes() == b'contenu'
    with pytest.raises(ab.CmdError, match='trop gros'):
        d.lire(NOM, str(t / 'z'), 6)
    assert not (t / 'z').exists()
    d.supprimer(NOM)
    assert d.lister() == [] and os.listdir(m / 'a' / 'b') == []


def test_nfs_aucun_lien_suivi(nfs):
    d, m, t = nfs
    (t / 'local').mkdir()
    (t / 'local' / NOM).write_bytes(b'copie locale')
    os.symlink('/dev/zero', m / 'sauvegardes' / NOM)
    assert d.lister() == []
    with pytest.raises(ab.CmdError):
        d.lire(NOM, str(t / 'y'))
    os.unlink(m / 'sauvegardes' / NOM)
    (m / 'sauvegardes').rmdir()
    os.symlink(t / 'local', m / 'sauvegardes')          # dossier remplacé par un lien vers les copies de la machine
    for f in (d.lister, lambda: d.supprimer(NOM), lambda: d.lire(NOM, str(t / 'y')),
              lambda: d.ecrire(str(t / 'local' / NOM), NOM)):
        with pytest.raises(ab.CmdError, match='lien'):
            f()
    assert (t / 'local' / NOM).read_bytes() == b'copie locale'


def test_nfs_tube_refuse_sans_bloquer(nfs):
    d, m, t = nfs
    os.mkfifo(m / 'sauvegardes' / NOM)
    with pytest.raises(ab.CmdError, match='ordinaire'):
        d.lire(NOM, str(t / 'y'))


def test_smb_et_sftp_plafonnes_par_le_noyau(tmp_path):
    import subprocess
    p = subprocess.run(ab._plafonner(['dd', 'if=/dev/zero', f'of={tmp_path}/x', 'bs=1k', 'count=100'], 10240),
                       capture_output=True)
    assert p.returncode != 0 and os.path.getsize(tmp_path / 'x') <= 10241


def test_cle_retiree_jamais_remise_sur_une_machine_sans_cle(tmp_path):
    o = kb.ouvrir(sauvegarde_ancienne(noeud(tmp_path / 'src')), PHRASE, __version__)
    plan = kb.plan_cluster(o, None, {}, revoquees=[clecluster.revoquee(CLE)])
    assert (plan['noeud'], plan['raison']) == ('non_repris', 'autre_cle')
    assert kb.plan_cluster(o, None, {})['noeud'] == 'tel_quel'      # machine réinstallée : reprise possible


def test_cluster_du_temoin_absent_de_la_sauvegarde_garde(tmp_path):
    for i, faire in enumerate((sauvegarde_ancienne, lambda r: sauvegarde(r)[0])):
        o = kb.ouvrir(faire(noeud(tmp_path / f'src{i}', temoin={'cl-w': CLE_TEMOIN})), PHRASE, __version__)
        dst = noeud(tmp_path / f'dst{i}', temoin={'cl-w': AUTRE, 'cl-neuf': 'Z' * 43})
        kb.restaurer_fichiers(o, dst, chown=False, cluster=kb.plan_cluster(o, *kb.cles_machine(dst)))
        w = json.loads(lire(dst, 'etc/kstore/witness.json'))['clusters']
        assert w['cl-w']['key'] == AUTRE and w['cl-neuf']['key'] == 'Z' * 43
        o = kb.ouvrir(faire(noeud(tmp_path / f'sans{i}')), PHRASE, __version__)         # témoin depuis la sauvegarde
        kb.restaurer_fichiers(o, dst, chown=False, cluster=kb.plan_cluster(o, *kb.cles_machine(dst)))
        assert json.loads(lire(dst, 'etc/kstore/witness.json'))['clusters'] == w


def test_sauvegarde_d_avant_l_entree_dans_le_cluster(tmp_path):
    ecrire(tmp_path / 'src', 'etc/kstore/autre.json', '{}')
    for i, faire in enumerate((sauvegarde_ancienne, lambda r: sauvegarde(r, {'enabled': False})[0])):
        with um.patch('tests.unit.test_cle_cluster_kbak.HA', {'enabled': False}):
            o = kb.ouvrir(faire(str(tmp_path / 'src')), PHRASE, __version__)
        dst = noeud(tmp_path / f'dst{i}')
        plan = kb.plan_cluster(o, *kb.cles_machine(dst))
        assert (plan['noeud'], plan['raison']) == (None, 'hors_cluster') and 'en fait sortir' in kb.plan_note(plan)
        assert kb.plan_cluster(o, None, {})['raison'] is None


@pytest.mark.parametrize('typ', ['smb', 'nfs', 'sftp'])
def test_destination_en_echec_dite_et_alertee(monkeypatch, tmp_path, typ):
    """L'échec d'une destination levait TypeError : ni compte rendu, ni alerte pour une sauvegarde planifiée."""
    import subprocess
    from kstore.agent import alertes
    d = {'id': 'nas', 'type': typ, 'enabled': True, 'host': 'h', 'path': '', 'user': 'u', 'share': 's', 'export': '/e',
         'nfs_version': '4.2', 'port': 22}
    vu, etats = [], []
    monkeypatch.setattr(ab, 'run', lambda *a, **k: subprocess.CompletedProcess(a[0], 1, '', 'NT_STATUS_HOST_UNREACHABLE'))
    vrai = ab.tempfile.mkstemp
    monkeypatch.setattr(ab.tempfile, 'mkstemp', lambda prefix='', dir=None: vrai(prefix=prefix, dir=tmp_path))
    for k, v in (('MNT', str(tmp_path / 'mnt')), ('sftp_cle', lambda: None), ('log', lambda m: None), ('_locales', lambda: []),
                 ('config', lambda: {'destinations': [d], 'local_keep': 3, 'retention': 3}), ('_retenir_local', lambda *a: None),
                 ('_secrets_lire', lambda: {'passphrase': PHRASE}), ('_etat', dict), ('_etat_ecrire', etats.append),
                 ('_alerter_anciennes', lambda s, c: vu.append(c))):
        monkeypatch.setattr(ab, k, v)
    f = tmp_path / 'x.kbak'
    f.write_bytes(b'x')
    monkeypatch.setattr(ab, 'creer', lambda ph: str(f))
    monkeypatch.setattr(alertes, 'signaler', lambda *a, **k: vu.append(a[0]))
    r = ab.lancer('planification', manuel=False)
    assert r['ok'] is False and 'nas : ' in r['error'] and etats[0]['last'] is r
    assert vu == [False, ab.ALERTE]                     # anciennes : destination non lue, alerte d'échec envoyée
