"""« Mettre à jour le cluster » (1.9.7) : contrôles préalables, plan (passif d'abord), journal, fusion des deux vues,
validation d'un plan reçu, retour arrière proposé, et cycle d'un nœud dans le démon (moteur simulé)."""
import copy
import json

import pytest

from kstore import had
from kstore import majcluster as mc

DRBD_OK = {'kha': {'cs': 'Connected', 'disk': 'UpToDate', 'peer_disk': 'UpToDate', 'oos_kib': 0}}


def rapport(node, role, **kw):
    r = {'node': node, 'mode': 'ap', 'role': role, 'ressources': {}, 'maintenance': False, 'coupe_repl': False,
         'coupe_lien': False, 'pairs_coupes': [], 'arret': False, 'en_cours': False, 'alerte': '', 'incompletes': [],
         'immuable': True, 'version': '1.9.6', 'essai': False, 'libre': 10 << 30,
         'maj': {'courante': '1.9.6', 'nouvelle': '1.9.7', 'erreur': None}, 'services_echec': [], 'kbak': True,
         'drbd': copy.deepcopy(DRBD_OK), 'temoin_ok': None, 'source': None}
    r.update(kw)
    return r


VUE = {'peer': '01b', 'deux_chemins': True}


def ctl(cs):
    return {c['id']: c for c in cs}


def test_controles_tout_passe_et_plan_passif_dabord():
    loc, pair = rapport('01a', 'active'), rapport('01b', 'passive')
    cs = mc.controles(loc, pair, VUE)
    assert mc.tout_ok(cs), [c for c in cs if not c['ok']]
    p = mc.nouveau_plan(loc, pair, cs, 'admin', None, None, alea='abcdef')
    assert p['ordre'] == ['01b', '01a'] and p['cible'] == '1.9.7' and p['depart'] == '1.9.6'
    assert p['noeuds']['01a']['actif_avant'] and not p['noeuds']['01b']['actif_avant']
    assert p['etat'] == 'en_cours' and mc.ID.match(p['id'])
    assert list(p['noeuds']['01b']['etapes']) == mc.ETAPES


def test_ordre_vu_du_passif():
    assert mc.ordre_noeuds('ap', rapport('01b', 'passive'), rapport('01a', 'active')) == ['01b', '01a']


def test_ordre_actif_actif_le_porteur_de_a_en_dernier():
    a = rapport('01a', 'active', mode='aa', ressources={'kha': {'role': 'active'}, 'khb': {'role': 'passive'}})
    b = rapport('01b', 'active', mode='aa', ressources={'kha': {'role': 'passive'}, 'khb': {'role': 'active'}})
    assert mc.ordre_noeuds('aa', a, b) == ['01b', '01a']
    assert mc.ordre_noeuds('aa', b, a) == ['01b', '01a']


@pytest.mark.parametrize('quoi, modif, bloque', [
    ('replication', {'drbd': {'kha': {'cs': 'SyncSource', 'disk': 'UpToDate', 'peer_disk': 'Inconsistent', 'oos_kib': 2048}}}, 'replication'),
    ('octets restants', {'drbd': {'kha': {'cs': 'Connected', 'disk': 'UpToDate', 'peer_disk': 'UpToDate', 'oos_kib': 8}}}, 'replication'),
    ('maintenance', {'maintenance': True}, 'noeuds'),
    ('service en échec', {'services_echec': ['nfs-server.service']}, 'noeuds'),
    ('essai non confirmé', {'essai': True}, 'noeuds'),
    ('alerte HA', {'alerte': 'pair perdu'}, 'noeuds'),
    ('pas de .kbak', {'kbak': False}, 'sauvegarde'),
    ('disque plein', {'libre': 100 << 20}, 'espace'),
    ('Debian classique', {'immuable': False}, 'immuable'),
    ('erreur de source', {'maj': {'courante': '1.9.6', 'nouvelle': None, 'erreur': 'Signature verification failed'}}, 'mise_a_jour'),
])
def test_un_seul_controle_en_echec_bloque(quoi, modif, bloque):
    loc, pair = rapport('01a', 'active'), rapport('01b', 'passive', **modif)
    if quoi in ('replication', 'octets restants'):
        loc = rapport('01a', 'active', **modif)
    cs = mc.controles(loc, pair, VUE)
    assert not mc.tout_ok(cs)
    assert not ctl(cs)[bloque]['ok'], quoi


def test_pair_vu_sur_un_seul_chemin_bloque():
    cs = mc.controles(rapport('01a', 'active'), rapport('01b', 'passive'), dict(VUE, deux_chemins=False))
    assert not ctl(cs)['noeuds']['ok']


def test_pair_injoignable_et_trois_noeuds_refuses():
    cs = mc.controles(rapport('01a', 'active'), None, dict(VUE, erreur_pair='injoignable'))
    assert not mc.tout_ok(cs) and 'injoignable' in ctl(cs)['noeuds']['detail']
    cs = mc.controles(rapport('01a', 'active', mode='n3'), rapport('01b', 'active', mode='n3'), VUE)
    assert not ctl(cs)['mode']['ok']


def test_versions_differentes_refusees_sauf_reprise():
    cs = mc.controles(rapport('01a', 'active', version='1.9.5'), rapport('01b', 'passive'), VUE)
    assert not ctl(cs)['versions']['ok']
    # reprise : 01b déjà en 1.9.7, 01a encore en 1.9.6 → seul 01a reste à faire
    pair = rapport('01b', 'passive', version='1.9.7', maj={'courante': '1.9.7', 'nouvelle': None, 'erreur': None})
    loc = rapport('01a', 'active')
    cs = mc.controles(loc, pair, VUE)
    assert ctl(cs)['versions']['ok'] and ctl(cs)['mise_a_jour']['ok'], cs
    p = mc.nouveau_plan(loc, pair, cs, 'admin', None, None)
    assert p['noeuds']['01b']['etat'] == 'fait' and mc.prochain(p) == '01a'


def test_deja_a_jour():
    loc = rapport('01a', 'active', version='1.9.7', maj={'nouvelle': None})
    pair = rapport('01b', 'passive', version='1.9.7', maj={'nouvelle': None})
    assert not ctl(mc.controles(loc, pair, VUE))['mise_a_jour']['ok']


def test_actif_actif_exige_le_temoin():
    a = rapport('01a', 'active', mode='aa', temoin_ok=True)
    b = rapport('01b', 'active', mode='aa', temoin_ok=False)
    assert not ctl(mc.controles(a, b, VUE))['temoin']['ok']


def test_fenetre():
    loc, pair = rapport('01a', 'active'), rapport('01b', 'passive')
    assert not ctl(mc.controles(loc, pair, VUE, {'debut': 100.0, 'fin': 50.0}, maintenant=10))['fenetre']['ok']
    p = mc.nouveau_plan(loc, pair, [], 'admin', None, {'debut': 100.0, 'fin': 200.0}, maintenant=10)
    assert p['etat'] == 'planifie'
    assert not mc.fenetre_ouverte(p, 50) and mc.fenetre_ouverte(p, 150) and mc.fenetre_passee(p, 250)


def test_etape_et_journal_horodate():
    p = mc.nouveau_plan(rapport('01a', 'active'), rapport('01b', 'passive'), [], 'admin', None, None)
    mc.etape(p, '01b', 'sauvegarde', 'encours', t=1000)
    mc.etape(p, '01b', 'sauvegarde', 'fait', 'kstore-01b.kbak', t=1001)
    mc.etape(p, '01b', 'maintenance', 'echec', 'pair pas prêt', t=1002)
    n = p['noeuds']['01b']
    assert n['etat'] == 'echec' and n['debut'] == 1000 and n['etape'] == 'maintenance'
    assert [e['t'] for e in p['journal']] == [1000, 1001, 1002]
    assert p['journal'][-1]['niveau'] == 'erreur' and 'pair pas prêt' in p['journal'][-1]['msg']


def test_fusion_chacun_fait_foi_pour_son_noeud():
    base = mc.nouveau_plan(rapport('01a', 'active'), rapport('01b', 'passive'), [], 'admin', None, None)
    ici, la = copy.deepcopy(base), copy.deepcopy(base)
    mc.journaliser(ici, '01a', 'A', t=2)
    la['noeuds']['01b']['etat'] = 'fait'
    mc.journaliser(la, '01b', 'B', t=1)
    f = mc.fusionner(ici, la, '01a', '01b')
    assert f['noeuds']['01b']['etat'] == 'fait' and [e['msg'] for e in f['journal']] == ['B', 'A']
    la['etat'], la['erreur'] = 'arrete', '01b ne revient pas'
    f = mc.fusionner(ici, la, '01a', '01b')
    assert f['etat'] == 'arrete' and f['erreur'] == '01b ne revient pas'


def test_plan_recu_valide():
    p = mc.nouveau_plan(rapport('01a', 'active'), rapport('01b', 'passive'), [], 'admin', None, None, alea='abcdef')
    assert mc.valider_plan_recu(copy.deepcopy(p), ['01a', '01b'])
    for modif in ({'source': '/etc'}, {'cible': '1.9.7; rm'}, {'ordre': ['01a', 'x']}, {'id': 'autre'}, {'etat': 'n_importe'}):
        q = dict(copy.deepcopy(p), **modif)
        with pytest.raises(ValueError):
            mc.valider_plan_recu(q, ['01a', '01b'])
    assert mc.valider_plan_recu(dict(copy.deepcopy(p), source=mc.SOURCE_FICHIERS), ['01a', '01b'])


def test_retour_propose():
    e = {'version': '1.9.7', 'entrees': [{'version': '1.9.6', 'secours': False}, {'version': '1.9.7', 'secours': False}]}
    r = mc.proposition_retour(e, '1.9.6', '1.9.7')
    assert r['possible'] and r['version'] == '1.9.6'
    # rien écrit : pas de retour
    assert mc.proposition_retour({'version': '1.9.6', 'entrees': [{'version': '1.9.6'}]}, '1.9.6', '1.9.7') is None
    # écrite mais pas démarrée (retour automatique déjà fait) : rien à défaire
    r = mc.proposition_retour({'version': '1.9.6', 'entrees': [{'version': '1.9.6'}, {'version': '1.9.7'}]}, '1.9.6', '1.9.7')
    assert r and not r['possible']


def test_clients_et_resynchro():
    avant = [['10.0.0.11', 50001, 3260], ['10.0.0.12', 50002, 3260], ['10.0.0.12', 700, 2049]]
    apres = [['10.0.0.11', 60001, 3260], ['10.0.0.12', 701, 2049]]
    assert mc.clients_manquants(avant, apres) == ['10.0.0.12:3260']
    assert mc.clients_manquants(avant, apres + [['10.0.0.12', 1, 3260]]) == []
    assert mc.resynchro_finie(DRBD_OK)
    assert not mc.resynchro_finie({'kha': dict(DRBD_OK['kha'], oos_kib=4)})
    assert not mc.resynchro_finie({})


# ================================================================================================ cycle dans le démon
class Moteur:
    """Moteur root simulé : chaque appel noté ; réponses selon l'opération."""

    def __init__(self, version='1.9.6'):
        self.appels, self.version, self.essai = [], version, False
        self.maj_ok = True

    def __call__(self, op, args=None, timeout=600):
        self.appels.append(op)
        if op == 'appbackup.run':
            return {'ok': True, 'file': 'kstore-01b_1.9.6_x.kbak'}
        if op == 'ha.status':
            return {'role': 'passive', 'maintenance': True, 'drbd': DRBD_OK['kha'], 'conns': []}
        if op == 'socle.maj_lancer':
            return {'unit': 'kstore-socle-maj'}
        if op == 'socle.maj_statut':
            return {'etat': 'inactive', 'resultat': 'success' if self.maj_ok else 'exit-code', 'journal': 'DOWNLOAD INVALID'}
        if op == 'socle.etat':
            return {'actif': True, 'version': self.version, 'essai': self.essai,
                    'entrees': [{'version': '1.9.6', 'secours': False}, {'version': '1.9.7', 'secours': False}]}
        if op == 'services':
            return [{'unit': 'nfs-server.service', 'active': 'active'}]
        return {}


def demon(monkeypatch, tmp_path, moteur, node='01b', peer='01a'):
    monkeypatch.setattr(mc, 'ETAT', str(tmp_path / 'maj.json'))
    monkeypatch.setattr(mc, 'ARCHIVES', str(tmp_path / 'arch.json'))
    monkeypatch.setattr(had, 'agent', moteur)
    monkeypatch.setattr(had, 'journal', lambda m, n=None: None)
    monkeypatch.setattr(had.time, 'sleep', lambda s: None)
    d = had.Demon.__new__(had.Demon)
    d.c = {'node': node, 'peer': peer, 'cluster': 'cl-test', 'peer_ip': '10.0.20.32', 'peer_mgmt': '10.0.0.32',
           'port_ha': 7795}
    d.aa, d.local, d.pair, d.alerte, d.en_cours, d.proc = False, {}, {}, '', False, {}
    d.coupe_demandee = False
    d.vu = {'repl': 0.0, 'mgmt': 0.0}
    d.majc_init()
    d.envois = []
    d.requete = lambda x, req, timeout=20: (d.envois.append((x, req.get('k'))), {'ok': True})[1]
    d.verifier_entree = lambda: None
    d._entree = lambda: setattr(d, 'proc', {'etapes': [{'id': 'bascule', 'detail': 'kha → 01a'}]})
    d._sortie = lambda: None
    d._proc_debut = lambda sens: None
    return d


def plan_ap():
    p = mc.nouveau_plan(rapport('01a', 'active'), rapport('01b', 'passive'), [], 'admin', None, None, alea='abcdef')
    p['coordinateur'] = '01a'
    return p


def test_cycle_avant_redemarrage_dans_lordre(monkeypatch, tmp_path):
    m = Moteur()
    d = demon(monkeypatch, tmp_path, m)
    d.majc = plan_ap()
    d.majc_cycle()
    ordre = [x for x in m.appels if x in ('appbackup.run', 'socle.maj_lancer', 'socle.etat', 'reboot')]
    assert ordre == ['appbackup.run', 'socle.maj_lancer', 'socle.etat', 'reboot']
    n = d.majc['noeuds']['01b']
    assert n['etape'] == 'redemarrage' and n['etapes']['redemarrage']['etat'] == 'encours'
    assert n['etapes']['sauvegarde']['etat'] == n['etapes']['maintenance']['etat'] == n['etapes']['mise_a_jour']['etat'] == 'fait'
    assert n['kbak'] == 'kstore-01b_1.9.6_x.kbak' and n['boot_id']
    assert json.load(open(mc.ETAT))['noeuds']['01b']['etape'] == 'redemarrage'      # gardé sur disque


def test_echec_de_limage_arret_net_et_alerte(monkeypatch, tmp_path):
    m = Moteur()
    m.maj_ok = False
    d = demon(monkeypatch, tmp_path, m)
    d.majc = plan_ap()
    d.majc_cycle()
    assert 'reboot' not in m.appels
    assert d.majc['etat'] == 'arrete' and 'DOWNLOAD INVALID' in d.majc['erreur']
    assert d.majc['noeuds']['01b']['etapes']['mise_a_jour']['etat'] == 'echec'
    assert 'alerts.signal' in m.appels and ('01a', 'majc-maj') in d.envois     # alerte + plan arrêté recopié
    assert not any(k == 'majc-tour' for _, k in d.envois)                       # aucun nœud suivant


def test_reprise_apres_redemarrage_puis_main_passee(monkeypatch, tmp_path):
    m = Moteur(version='1.9.7')
    d = demon(monkeypatch, tmp_path, m)
    p = plan_ap()
    n = p['noeuds']['01b']
    n.update(etat='en_cours', etape='redemarrage', boot_id='ancien-demarrage', clients_avant=[])
    n['etapes']['redemarrage']['etat'] = 'encours'
    d.majc = p
    d.majc_reprendre()
    d.majc_fil.join(5)
    assert n['etat'] == 'fait' and n['version_apres'] == '1.9.7'
    assert all(n['etapes'][e]['etat'] == 'fait' for e in ('redemarrage', 'controle', 'sortie', 'resynchro', 'clients'))
    assert ('01a', 'majc-tour') in d.envois


def test_mauvaise_version_apres_redemarrage(monkeypatch, tmp_path):
    m = Moteur(version='1.9.6')             # retour automatique : l'ancienne version a démarré
    d = demon(monkeypatch, tmp_path, m)
    p = plan_ap()
    n = p['noeuds']['01b']
    n.update(etat='en_cours', etape='redemarrage', boot_id='ancien')
    n['etapes']['redemarrage']['etat'] = 'encours'
    d.majc = p
    d.majc_reprendre()
    d.majc_fil.join(5)
    assert p['etat'] == 'arrete' and n['etapes']['controle']['etat'] == 'echec'
    assert 'au lieu de 1.9.7' in p['erreur']


def test_demon_relance_sans_redemarrage_arrete(monkeypatch, tmp_path):
    m = Moteur()
    d = demon(monkeypatch, tmp_path, m)
    p = plan_ap()
    n = p['noeuds']['01b']
    n.update(etat='en_cours', etape='mise_a_jour')
    n['etapes']['mise_a_jour']['etat'] = 'encours'
    d.majc = p
    d.majc_reprendre()
    assert p['etat'] == 'arrete' and 'interrompue' in p['erreur']


def test_dernier_noeud_fini(monkeypatch, tmp_path):
    m = Moteur(version='1.9.7')
    d = demon(monkeypatch, tmp_path, m, node='01a', peer='01b')
    p = plan_ap()
    p['noeuds']['01b']['etat'] = 'fait'
    n = p['noeuds']['01a']
    n.update(etat='en_cours', etape='redemarrage', boot_id='ancien', clients_avant=[])
    n['etapes']['redemarrage']['etat'] = 'encours'
    d.majc = p
    d.majc_reprendre()
    d.majc_fil.join(5)
    assert p['etat'] == 'fini' and p['fini']


def test_arret_demande_le_suivant_ne_commence_pas(monkeypatch, tmp_path):
    d = demon(monkeypatch, tmp_path, Moteur(version='1.9.7'), node='01a', peer='01b')
    p = plan_ap()
    p['noeuds']['01b']['etat'] = 'fait'
    p['arret_demande'] = True
    d.majc = p
    d.majc_peut_commencer()
    assert p['etat'] == 'arrete' and not d.majc_fil


def test_surveillance_noeud_qui_ne_revient_pas(monkeypatch, tmp_path):
    d = demon(monkeypatch, tmp_path, Moteur(), node='01a', peer='01b')
    p = plan_ap()
    n = p['noeuds']['01b']
    n.update(etat='en_cours', etape='redemarrage')
    n['etapes']['redemarrage'].update(etat='encours', t=had.time.time() - mc.DELAIS['retour'] - 60)
    d.majc = p
    d.majc_surveiller(lu=False)
    assert p['etat'] == 'arrete' and 'ne revient pas' in p['erreur']


def test_planifie_controles_refaits_a_louverture(monkeypatch, tmp_path):
    d = demon(monkeypatch, tmp_path, Moteur(), node='01a', peer='01b')
    p = plan_ap()
    p.update(etat='planifie', fenetre={'debut': 0.0, 'fin': None})
    d.majc = p
    d.majc_controles = lambda src, f: ([{'id': 'replication', 'ok': False, 'detail': 'SyncSource'}], {}, {})
    d.majc_repris = True
    d.majc_tic()
    assert p['etat'] == 'arrete' and 'SyncSource' in p['erreur']


def test_action_distante_refusee_hors_maintenance(monkeypatch, tmp_path):
    m = Moteur()
    d = demon(monkeypatch, tmp_path, m)
    d.local = {'maintenance': False, 'role': 'active'}
    with pytest.raises(ValueError, match='pas en maintenance'):
        d.noeud_recu({'action': 'reboot', '_n': '01a', 'par': 'admin'})
    d.local = {'maintenance': True, 'role': 'passive'}
    d.noeud_recu({'action': 'reboot', '_n': '01a', 'par': 'admin'})
    assert m.appels[-1] == 'reboot'


# ================================================================================================ état perdu au redémarrage (1.9.9)
# Essai banc de la 1.9.7 (1.9.7 → 1.9.8) : /var/lib/kstore-ha était en RAM sur le système immuable ; le nœud
# redémarré sur la nouvelle image n'avait plus le plan, le cycle ne reprenait pas et l'autre nœud restait « en cours ».
def plan_pair_noeud_redemarre(etape='mise_a_jour'):
    p = plan_ap()
    n = p['noeuds']['01b']
    n.update(etat='en_cours', etape=etape, clients_avant=[])
    for e in ('sauvegarde', 'maintenance'):
        n['etapes'][e]['etat'] = 'fait'
    n['etapes'][etape]['etat'] = 'encours'
    return p


def test_dossier_du_plan_persiste_par_le_socle():
    import os
    conf = open(os.path.join(os.path.dirname(had.__file__), '..', 'packaging', 'socle', 'app.conf')).read()
    persiste = next(l for l in conf.splitlines() if l.startswith('SOCLE_PERSISTE=')).split('=', 1)[1].strip('"').split()
    assert os.path.dirname(mc.ETAT) in persiste and os.path.dirname(mc.ARCHIVES) in persiste


@pytest.mark.parametrize('etape', ['mise_a_jour', 'redemarrage'])
def test_plan_repris_du_pair_apres_redemarrage_sans_etat_local(monkeypatch, tmp_path, etape):
    m = Moteur(version='1.9.7')
    d = demon(monkeypatch, tmp_path, m)
    lp = plan_pair_noeud_redemarre(etape)
    d.requete = lambda x, req, timeout=20: (d.envois.append((x, req.get('k'))),
                                           {'ok': True, 'plan': copy.deepcopy(lp)} if req.get('k') == 'majc-plan'
                                           else {'ok': True})[1]
    assert d.majc is None
    assert d.majc_reprendre() is True
    d.majc_fil.join(5)
    n = d.majc['noeuds']['01b']
    assert n['etat'] == 'fait' and n['version_apres'] == '1.9.7'
    assert all(n['etapes'][e]['etat'] == 'fait' for e in ('mise_a_jour', 'redemarrage', 'controle', 'sortie', 'resynchro'))
    assert any('repris du pair' in l['msg'] for l in d.majc['journal'])
    assert json.load(open(mc.ETAT))['id'] == lp['id'] and ('01a', 'majc-tour') in d.envois


def test_plan_du_pair_pas_repris_sur_l_ancienne_version_ou_pair_injoignable(monkeypatch, tmp_path):
    d = demon(monkeypatch, tmp_path, Moteur(version='1.9.6'))     # retour automatique : ancienne version démarrée
    lp = plan_pair_noeud_redemarre()
    d.requete = lambda x, req, timeout=20: {'ok': True, 'plan': copy.deepcopy(lp)}
    assert d.majc_reprendre() is None and d.majc is None
    d.requete = lambda x, req, timeout=20: None
    assert d.majc_reprendre() is False                                # relu au tour suivant
    assert mc.plan_a_reprendre(dict(lp, etat='arrete'), '01b', '1.9.7') is None
    n = plan_pair_noeud_redemarre('sortie')
    assert mc.plan_a_reprendre(n, '01b', '1.9.7') is None             # étape après le redémarrage : pas une reprise


def test_pair_qui_repond_sans_le_plan_arret_net_apres_le_delai(monkeypatch, tmp_path):
    d = demon(monkeypatch, tmp_path, Moteur(), node='01a', peer='01b')
    p = plan_pair_noeud_redemarre()
    d.majc, d.majc_pair = p, None
    d.majc_surveiller(lu=True)
    assert p['etat'] == 'en_cours' and d.majc_absent_t                # délai de grâce (reprise en cours chez le pair)
    d.majc_absent_t -= mc.DELAIS['plan_perdu'] + 1
    d.majc_surveiller(lu=True)
    assert p['etat'] == 'arrete' and "n'a plus le plan" in p['erreur']
    d2 = demon(monkeypatch, tmp_path, Moteur(), node='01a', peer='01b')
    p2 = plan_pair_noeud_redemarre()
    d2.majc, d2.majc_pair = p2, copy.deepcopy(p2)
    d2.majc_surveiller(lu=True)
    assert p2['etat'] == 'en_cours' and not d2.majc_absent_t


def test_vue_finie_apres_l_envoi_final_du_pair(monkeypatch, tmp_path):
    """Essais banc 1.9.9 : 01a fini le premier, 01b finit ensuite et envoie son plan fini (majc-maj) ; la vue de 01a
    ne doit pas rester « en cours » sur la dernière copie lue chez 01b."""
    d = demon(monkeypatch, tmp_path, Moteur(version='1.9.7'), node='01a', peer='01b')
    p = plan_ap()
    p['etat'] = 'en_cours'
    p['noeuds']['01a']['etat'] = 'fait'
    lu = json.loads(json.dumps(p))
    lu['noeuds']['01b'].update(etat='en_cours', etape='sortie')
    d.majc = json.loads(json.dumps(lu))
    d.majc_pair = lu                                   # dernière lecture : 01b en sortie de maintenance
    fin = json.loads(json.dumps(lu))
    fin['noeuds']['01b'].update(etat='fait', etape=None)
    fin.update(etat='fini', fini=123.0)
    d.majc_recevoir(mc.valider_plan_recu(fin, ['01a', '01b']))
    v = d.majc_vue()['plan']
    assert d.majc['etat'] == 'fini' and v['etat'] == 'fini'
    assert v['noeuds']['01b']['etat'] == 'fait'
    lectures = []
    d.majc_pair = dict(d.majc_pair, etat='en_cours')     # copie du pair encore en cours : une dernière lecture
    d.majc_lire_pair = lambda: lectures.append(1)
    d.majc_repris = True
    d.mode_n3 = lambda: False
    d.majc_tic()
    assert lectures == [1]
    d.majc_pair = dict(d.majc_pair, etat='fini')
    d.majc_tic()
    assert lectures == [1]                              # plus de lecture une fois les deux vues finies


# ================================================================================================ appliance à deux images
def etapes(*cv):
    return [{'couche': c, 'vers': v} for c, v in cv]


def rapport2(node, role, socle='0.0.1', appli='1.9.13', reste=(), **kw):
    return rapport(node, role, version=socle, images={'socle': socle, 'appli': appli},
                   maj={'courante': f'{socle}:{appli}', 'nouvelle': '0.0.2:1.9.14' if reste else None, 'erreur': None,
                        'etapes': etapes(*reste)}, **kw)


def etat2(socle='0.0.1', appli='1.9.13', entrees=('0.0.1',), emplacements=('1.9.13',), essai=False, essai_appli=None):
    return {'actif': True, 'version': socle, 'essai': essai, 'entrees': [{'version': v, 'secours': False} for v in entrees],
            'deux_images': {'images': [{'couche': 'socle', 'version': socle, 'essai': essai},
                                       {'couche': 'appli', 'version': appli, 'essai': essai_appli,
                                        'emplacements': [{'version': v} for v in emplacements]}]}}


def test_deux_images_un_plan_par_image():
    reste = (('appli', '1.9.14'), ('socle', '0.0.2'))
    a, b = rapport2('01a', 'active', reste=reste), rapport2('01b', 'passive', reste=reste)
    cs = mc.controles(a, b, VUE)
    assert mc.tout_ok(cs), [c for c in cs if not c['ok']]
    assert 'kstore 1.9.14 disponible' in ctl(cs)['mise_a_jour']['detail']
    p = mc.nouveau_plan(a, b, cs, 'admin', None, None, alea='abcdef')
    assert (p['couche'], p['depart'], p['cible']) == ('appli', '1.9.13', '1.9.14') and p['ordre'] == ['01b', '01a']
    # passage suivant : l'autre image
    a, b = (rapport2(n, r, appli='1.9.14', reste=reste[1:]) for n, r in (('01a', 'active'), ('01b', 'passive')))
    p = mc.nouveau_plan(a, b, mc.controles(a, b, VUE), 'admin', None, None, alea='abcdef')
    assert (p['couche'], p['depart'], p['cible']) == ('socle', '0.0.1', '0.0.2')


def test_deux_images_reprise_finit_l_image_commencee():
    """01b a déjà la nouvelle appli : le plan suivant la met d'abord sur 01a, sans toucher au socle de 01b."""
    a = rapport2('01a', 'active', reste=(('appli', '1.9.14'), ('socle', '0.0.2')))
    b = rapport2('01b', 'passive', appli='1.9.14', reste=(('socle', '0.0.2'),))
    cs = mc.controles(a, b, VUE)
    assert mc.tout_ok(cs), [c for c in cs if not c['ok']]
    p = mc.nouveau_plan(a, b, cs, 'admin', None, None, alea='abcdef')
    assert p['couche'] == 'appli' and p['cible'] == '1.9.14' 
    assert p['noeuds']['01b']['etat'] == 'fait' and mc.prochain(p) == '01a'


def test_deux_images_a_jour_ou_autre_etape_vue_refusees():
    cs = mc.controles(rapport2('01a', 'active'), rapport2('01b', 'passive'), VUE)
    assert not ctl(cs)['mise_a_jour']['ok']
    cs = mc.controles(rapport2('01a', 'active', reste=(('appli', '1.9.14'),)), rapport2('01b', 'passive'), VUE)
    assert not ctl(cs)['mise_a_jour']['ok'] and '01b' in ctl(cs)['mise_a_jour']['detail']


@pytest.mark.parametrize('nouvelle', [None, '1.9.13', '0.0.2-alpha'])
def test_noeud_reste_en_1_9_12_refus_clair(nouvelle):
    """Cluster passé nœud par nœud à la numérotation 0.0.1-alpha : pas de mise à jour roulante entre les deux systèmes, et la raison est dite."""
    a = rapport('01a', 'active', version='1.9.12', maj={'courante': '1.9.12', 'nouvelle': nouvelle, 'erreur': None})
    b = rapport2('01b', 'passive', socle='0.0.3', appli='0.0.1-alpha', reste=(('appli', '0.0.2-alpha'),))
    for loc, pair in ((a, b), (b, a)):
        c = ctl(mc.controles(copy.deepcopy(loc), copy.deepcopy(pair), VUE))['versions']
        assert not c['ok'] and '01a est encore sur l\'ancien système' in c['detail']


def test_deux_images_plan_recu_et_etapes_controles():
    p = plan2()
    assert mc.valider_plan_recu(dict(p), ['01a', '01b'])['couche'] == 'appli'
    with pytest.raises(ValueError, match='image'):
        mc.valider_plan_recu(dict(p, couche='noyau'), ['01a', '01b'])
    assert mc.etapes_de({'etapes': [{'couche': 'x', 'vers': '1.0.0'}, {'couche': 'socle', 'vers': '1;reboot'}, None]}) == []


def test_deux_images_essai_ecriture_retour():
    assert mc.en_essai(etat2(essai_appli={'version': '1.9.14', 'restants': 1})) and not mc.en_essai(etat2())
    e = etat2(emplacements=('1.9.13', '1.9.14'))
    assert mc.version_ecrite(e, 'appli', '1.9.14') and not mc.version_ecrite(e, 'socle', '1.9.14')
    r = mc.proposition_retour(etat2(appli='1.9.14', emplacements=('1.9.13', '1.9.14')), '1.9.13', '1.9.14', 'appli')
    assert r['possible'] and r['couche'] == 'appli' and r['version'] == '1.9.13'
    assert mc.proposition_retour(etat2(), '1.9.13', '1.9.14', 'appli') is None


def plan2():
    reste = (('appli', '1.9.14'),)
    a, b = rapport2('01a', 'active', reste=reste), rapport2('01b', 'passive', reste=reste)
    p = mc.nouveau_plan(a, b, [], 'admin', None, None, alea='abcdef')
    p['coordinateur'] = '01a'
    return p


class Moteur2(Moteur):
    def __init__(self, etat):
        super().__init__()
        self.etat, self.lance = etat, None

    def __call__(self, op, args=None, timeout=600):
        if op == 'socle.etat':
            self.appels.append(op)
            return self.etat
        if op == 'socle.maj_lancer':
            self.lance = args
        return super().__call__(op, args, timeout)


def test_deux_images_cycle_exige_l_image_du_plan(monkeypatch, tmp_path):
    m = Moteur2(etat2(emplacements=('1.9.13', '1.9.14')))
    d = demon(monkeypatch, tmp_path, m)
    d.majc = plan2()
    d.majc_cycle()
    assert m.lance == {'source': None, 'couche': 'appli'} and 'reboot' in m.appels
    m = Moteur2(etat2())                                          # rien d'écrit : pas de redémarrage
    d = demon(monkeypatch, tmp_path, m)
    d.majc = plan2()
    d.majc_cycle()
    assert 'reboot' not in m.appels and 'absente des emplacements' in d.majc['erreur']


@pytest.mark.parametrize('appli, etat', [('1.9.14', 'fait'), ('1.9.13', 'en_cours')])
def test_deux_images_controle_apres_redemarrage(monkeypatch, tmp_path, appli, etat):
    """La version contrôlée est celle de l'image du plan, pas celle du socle."""
    d = demon(monkeypatch, tmp_path, Moteur2(etat2(appli=appli, emplacements=('1.9.13', '1.9.14'))))
    p = plan2()
    n = p['noeuds']['01b']
    n.update(etat='en_cours', etape='redemarrage', boot_id='ancien-demarrage', clients_avant=[])
    n['etapes']['redemarrage']['etat'] = 'encours'
    d.majc = p
    d.majc_reprendre()
    d.majc_fil.join(5)
    if etat == 'fait':
        assert n['etat'] == 'fait' and n['version_apres'] == '1.9.14'
    else:
        assert p['etat'] == 'arrete' and 'au lieu de 1.9.14' in p['erreur']
