# SPDX-License-Identifier: AGPL-3.0-or-later
"""Mise en service d'une mise à jour sans vrai redémarrage (SOCLE_VOIES) : déclaration comparée aux unités, crochet SOCLE_VOIE_PRETE
(kstore/voie.py) libre, occupé ou bloqué, pause toujours levée, minuteries reportées, partages comparés, enchaînement par le vrai
socle_voies.py (systemd et images simulés), routes de la page. Cluster : test_voie_cluster.py. Rien n'est redémarré ici."""
from __future__ import annotations

import contextlib
import fcntl
import hashlib
import importlib.util
import inspect
import io
import json
import os
import re
import shlex
import socket
import sqlite3
import subprocess
import time
import types
from pathlib import Path

import pytest

from kstore import __version__, cli, majcluster, replserve, s3gw, socle_kstore as sk, travaux, voie as v
from kstore.agent import alertes, appbackup, confirmation, engine, ha_voie, maintenance, network, repl, server, storage, system
from kstore.agent.plan import PlanError
from kstore.api import agent, main, socle as api_socle
from kstore.schema import DesiredState
from test_acces_scelles import MDP, creer_admin, enrolee, entrer, m  # noqa: F401 - m : machine d'essai

RACINE = Path(__file__).resolve().parents[2]
SYSTEMD = RACINE / 'packaging' / 'systemd'
CTL = '/usr/sbin/kstore-ctl'


def app_conf() -> dict:
    out = {}
    for l in (RACINE / 'packaging' / 'socle' / 'app.conf').read_text().splitlines():
        if g := re.fullmatch(r'([A-Z_]+)=(.*)', l):
            out[g[1]] = shlex.split(g[2])[0] if g[2] else ''
    return out


@pytest.fixture
def vrai(tmp_path, monkeypatch):
    """Vrai module du socle ; son dossier /run est un dossier d'essai."""
    spec = importlib.util.spec_from_file_location('socle_voies_essai', RACINE / 'packaging' / 'socle-immuable' / 'bin' / 'socle.py')
    s = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(s)
    monkeypatch.setattr(s, 'journal', lambda *a, **k: None)
    monkeypatch.setattr(s, 'RUN', str(tmp_path / 'socle'))
    monkeypatch.setattr(s, 'app_conf', lambda chemin=None: app_conf())
    os.makedirs(s.RUN)
    return s


@pytest.fixture
def ici(tmp_path, monkeypatch):
    """Nœud seul, rien en cours ; l'horloge avance des attentes demandées, sans dormir."""
    x = types.SimpleNamespace(tmp=tmp_path, etats={}, alertes=[], journaux=[], t=[100000.0], tour=lambda: None, lances=[], cluster=None,
                              pools={}, partages=['iscsi a', 'nfs /srv/a'], arret='running', config={})
    vides = ('socle-voie', 'kstore-socle-maj', 'kstore-appbackup-restore')
    monkeypatch.setattr(v, 'RUN', str(tmp_path / 'run'))
    monkeypatch.setattr(v, 'MINUTERIES', str(tmp_path / 'agent' / 'minuteries.json'))
    monkeypatch.setattr(v, 'TRAVAUX_API', (str(tmp_path / 'travaux'), str(tmp_path / 'absent')))
    monkeypatch.setattr(v, 'S3_FERME', str(tmp_path / 's3-ferme.json'))
    monkeypatch.setattr(v, 'S3_REQUETES', str(tmp_path / 's3'))
    monkeypatch.setattr(v, 'MOTEUR', True)
    monkeypatch.setattr(v, '_actives', {})
    monkeypatch.setattr(v, '_horloge', lambda: x.t[0])
    monkeypatch.setattr(v, '_etat_service', lambda u: x.etats.get(u, 'inactive' if u.startswith(vides) else 'active'))
    monkeypatch.setattr(v, 'journal', lambda m, n='': x.journaux.append(m))
    monkeypatch.setattr(v, 'time', types.SimpleNamespace(time=time.time, monotonic=time.monotonic, sleep=lambda s: (x.t.__setitem__(0, x.t[0] + s), x.tour())))
    monkeypatch.setattr(v, 'glob', types.SimpleNamespace(glob=lambda p: []))
    monkeypatch.setattr(v, 'partages', lambda: list(x.partages))
    monkeypatch.setattr(ha_voie, 'raison', lambda pair=True: x.cluster)
    monkeypatch.setattr(storage, '_zfs_ok', lambda: True)
    monkeypatch.setattr(v, '_zpool', lambda *a: '\n'.join(x.pools) + '\n' if a[0] == 'list' else json.dumps({'pools': {a[-1]: x.pools[a[-1]]}}))
    monkeypatch.setattr(maintenance, 'ops_actives', lambda: [])
    monkeypatch.setattr(appbackup, 'STAGE', str(tmp_path / 'stage'))
    monkeypatch.setattr(network, 'NET_PENDING', str(tmp_path / 'net'))
    monkeypatch.setattr(majcluster, 'ETAT', str(tmp_path / 'maj-cluster.json'))
    monkeypatch.setattr(sk, 'alerte', lambda code, niveau, msg, t=None: x.alertes.append((code, niveau, msg)))
    monkeypatch.setattr(sk, 'socle', lambda: types.SimpleNamespace(config_courante=lambda: x.config, journal=lambda *a: None))

    def run(argv, **k):
        x.lances.append(argv)
        return subprocess.CompletedProcess(argv, 0, x.arret + '\n' if argv[1] == 'is-system-running' else '', '')
    monkeypatch.setattr(v, 'subprocess', types.SimpleNamespace(run=run, TimeoutExpired=subprocess.TimeoutExpired))
    return x


def posee() -> dict:
    return json.loads(Path(v.RUN, 'pause.json').read_text())


# ============================================================================================== déclaration
def test_declaration(vrai):
    c, V = app_conf(), vrai._voies()
    assert c['SOCLE_VOIES'].split() == ['services', 'kexec']          # JAMAIS soft-reboot (dit dans app.conf)
    assert shlex.split(c['SOCLE_VOIE_PRETE']) == [CTL, 'socle-voie-prete']
    plus = V._plus_a_chaud(c)
    assert plus == ['usr/libexec/kstore/']
    for p in ('usr/lib/python3/dist-packages/kstore/voie.py', 'usr/sbin/kstore-ctl', 'usr/libexec/kstore/repl-serve', 'usr/lib/kstore/coupure.env'):
        assert V._a_chaud_permis(p, 'kstore', plus), p
    # unités, modules (ZFS, DRBD), noyau, générateur : jamais par la voie services
    for p in ('usr/lib/systemd/system/kstore-agent.service', 'usr/lib/modules/6.12/updates/zfs.ko.xz', 'usr/sbin/zpool', 'usr/lib/modprobe.d/kstore-drbd.conf',
              'usr/lib/systemd/system-generators/kstore-socle-generator', 'usr/sbin/kstore-agent'):
        assert not V._a_chaud_permis(p, 'kstore', plus), p


def test_unites_livrees_dans_l_image():
    """Arrêter une unité absente rend un code non nul : la voie échouerait en redémarrage complet."""
    for u in app_conf()['SOCLE_SERVICES'].split():
        assert (SYSTEMD / u).is_file(), u


# unités laissées en place par la voie « services », et pourquoi
CHEMIN_DES_DONNEES = {'kstore-drbd-arret.service', 'kstore-ha-actif.target', 'kstore-nfs-racine.service', 'kstore-nfs@.service', 'kstore-nvmet.service',
                      'kstore-vdo.service', 'srv-kstore.mount'}
DEMARRAGE = {'kstore-firewall.service', 'kstore-firstboot.service', 'kstore-reseau-initial.service', 'kstore-socle-appliquer.service',
             'kstore-sshkeys.service', 'kstore-usb-bootok.service', 'kstore-usb-garde.service', 'kstore-usb-persist.service'}
SYSTEME = {'kstore-repl-sshd.service', 'rtslib-fb-targetctl-kstore.conf'}


def test_chaque_unite_classee(vrai):
    unites = set(vrai._voies()._unites(app_conf()))
    assert unites == set(app_conf()['SOCLE_SERVICES'].split())
    toutes = {p.name for p in SYSTEMD.iterdir()}
    assert unites | CHEMIN_DES_DONNEES | DEMARRAGE | SYSTEME == toutes
    assert not unites & (CHEMIN_DES_DONNEES | DEMARRAGE | SYSTEME)
    for u in unites:
        assert not re.search(r'(?m)^ExecStop', (SYSTEMD / u).read_text()), f'{u} : code exécuté à l\'arrêt'


def test_partages_pas_arretes_avec_les_services():
    """Aucune unité du chemin des données ne s'arrête avec un service de kstore, et aucun de ces services n'en commande une."""
    unites = set(app_conf()['SOCLE_SERVICES'].split())
    lien = re.compile(r'(?m)^(?:Requires|BindsTo|PartOf|Requisite)=(.*)$')
    for p in SYSTEMD.iterdir():
        for l in lien.findall(p.read_text()):
            assert p.name in unites or not set(l.split()) & unites, p.name
        if p.name in unites:
            assert not re.search(r'(?m)^(Conflicts|PropagatesStopTo)=', p.read_text()), p.name


def test_aucune_unite_ne_survit_a_un_arret():
    for p in SYSTEMD.iterdir():
        t = p.read_text()
        if re.search(r'(?m)^DefaultDependencies=no', t) and 'usb' not in p.name:
            assert re.search(r'(?m)^Conflicts=.*\bshutdown\.target\b', t) and re.search(r'(?m)^Before=.*\bshutdown\.target\b', t), p.name


def test_plus_aucun_redemarrage_direct_sur_l_appliance(monkeypatch):
    """Un « systemctl reboot » peut devenir un kexec ou un soft-reboot : jamais sur le système immuable. Bouton « Redémarrer » et mise à
    jour roulante du cluster (opération « reboot » du moteur) : redémarrage complet, comme avant."""
    vus = []
    monkeypatch.setattr(v, '_etat_service', lambda u: 'inactive')
    monkeypatch.setattr(system, 'run', lambda a, **k: vus.append(a))
    monkeypatch.setattr(sk, 'actif', lambda: True)
    server.OPS['reboot'][1]({})
    monkeypatch.setattr(sk, 'actif', lambda: False)
    server.OPS['reboot'][1]({})
    assert vus[0][-2:] == ['/usr/sbin/socle', 'redemarrer-complet'] and vus[1][-2:] == ['systemctl', 'reboot'] and vus[0][:3] == vus[1][:3]
    directs = {p.name for p in (RACINE / 'kstore').rglob('*.py') if '_vendor' not in p.parts and re.search(r"systemctl', 'reboot'|systemctl reboot'", p.read_text())}
    assert directs <= {'system.py', 'usbsys.py'}             # clé USB : hors du socle


def test_mise_a_jour_roulante_inchangee():
    from kstore import had
    s = inspect.getsource(had.MajCluster)
    assert "agent('reboot'" in s and not re.search(r'maj_activer|socle\.voie|socle_voie|kexec', s)


# ============================================================================================== crochet
def test_libre(ici, capsys):
    assert v.crochet(['verifier', 'services']) == 0 and v.crochet(['verifier', 'kexec']) == 0 and v.crochet(['verifier', 'complet']) == 0
    assert v.en_pause() is None and capsys.readouterr().out == ''


@pytest.mark.parametrize('geste', ['verifier', 'avant'])
def test_soft_reboot_toujours_refuse(ici, geste):
    assert v.crochet([geste, 'soft-reboot']) == 1 and v.en_pause() is None
    for a in ([], ['avant'], ['avant', 'autre'], ['apres', 'services'], ['autre', 'services']):
        assert v.crochet(a) == 2


def dater(f, il_y_a):
    os.utime(f, (v._horloge() - il_y_a,) * 2)


def annoncer(quoi, il_y_a=5):
    os.makedirs(v.TRAVAUX_API[0], exist_ok=True)
    Path(v.TRAVAUX_API[0], f'{quoi}-1').touch()
    dater(Path(v.TRAVAUX_API[0], f'{quoi}-1'), il_y_a)


def occuper(ici, monkeypatch, quoi):
    if quoi == 'cluster':
        ici.cluster = ha_voie.HORS
        return ha_voie.HORS
    if quoi in v.NOMS:
        v._actives[1] = (quoi, time.monotonic())
        return v.NOMS[quoi]
    if quoi in v.API:
        annoncer(quoi)
        return v.API[quoi]
    if quoi == 'zfs':
        ici.pools = {'tank': {'state': 'ONLINE', 'scan_stats': {'state': 'SCANNING', 'function': 'RESILVER'}}}
        return 'pool tank : resilver en cours'
    if quoi == 'raid':
        f = ici.tmp / 'md0' / 'md' / 'sync_action'
        f.parent.mkdir(parents=True)
        f.write_text('recover\n')
        monkeypatch.setattr(v, 'glob', types.SimpleNamespace(glob=lambda p: [str(f)] if 'sync_action' in p else []))
        return ' : recover en cours'
    if quoi == 'assistant':
        monkeypatch.setattr(maintenance, 'ops_actives', lambda: [{'x': 1}])
        return v.ASSISTANT
    if quoi == 'emission':
        monkeypatch.setattr(v, '_verrous_tenus', lambda p: True)
        return v.EMISE
    if quoi == 'reception':
        monkeypatch.setattr(v, '_reception', lambda: True)
        return v.RECUE
    if quoi == 's3':
        Path(v.S3_REQUETES).touch()
        dater(v.S3_REQUETES, 60)
        return v.S3
    if quoi == 'restauration':
        Path(appbackup.STAGE).touch()
        return v.RESTAURATION
    if quoi == 'reseau':
        Path(network.NET_PENDING).touch()
        return v.RESEAU
    if quoi == 'maj-cluster':
        Path(majcluster.ETAT).write_text('{"etat": "en_cours"}')
        return v.MAJ_CLUSTER
    if quoi == 'image':
        ici.etats['kstore-socle-maj.service'] = 'activating'
        return v.MAJ
    raise AssertionError(quoi)


@pytest.mark.parametrize('voie', ['services', 'kexec', 'complet'])
@pytest.mark.parametrize('quoi', ['cluster', 'snapshot.run', 'appbackup.run', 'apply', 'envoi', 'tache', 'requete', 'zfs', 'raid', 'assistant', 'emission',
                                  'reception', 's3', 'restauration', 'reseau', 'maj-cluster', 'image'])
def test_occupe_plus_tard_et_rien_n_est_coupe(ici, monkeypatch, capsys, quoi, voie):
    dit = occuper(ici, monkeypatch, quoi)
    for geste in ('verifier', 'avant'):
        assert v.crochet([geste, voie]) == 75
        assert dit in capsys.readouterr().out and v.en_pause() is None and not Path(v.RUN, 'pause.json').exists()
    assert not any('stop' in a for a in ici.lances)


def test_noeud_hors_maintenance_aucune_pause_meme_courte(ici, monkeypatch):
    ici.cluster = ha_voie.HORS
    monkeypatch.setattr(v, '_poser', lambda *a: pytest.fail('pause posée sur un nœud qui sert'))
    assert v.crochet(['avant', 'services']) == 75


def test_avant_attend_la_fin_puis_ferme(ici):
    v._actives[1] = ('snapshot.run', time.monotonic())
    vus = []

    def tour():
        vus.append(posee()['ferme'])
        if len(vus) == 3:
            v._actives.clear()
    ici.tour = tour
    assert v.crochet(['avant', 'services']) == 0
    assert vus == [False] * 3 and posee()['ferme'] is True and posee()['voie'] == 'services'
    assert json.loads(Path(v.RUN, 'partages.json').read_text()) == ici.partages
    assert v.crochet(['apres', 'services', 'reussie']) == 0 and v.en_pause() is None and not Path(v.RUN, 'partages.json').exists()


def test_travail_ou_cluster_apparu_au_dernier_moment(ici):
    """Vu au dernier regard, pause déjà fermée : elle est rouverte, puis levée si rien ne finit."""
    n = [0]
    vrai = v.occupe
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(v, 'occupe', lambda: (n.__setitem__(0, n[0] + 1), ([], []) if n[0] % 2 else (['x'], []))[1])
        assert v.crochet(['avant', 'services']) == 75 and v.en_pause() is None
    assert vrai is v.occupe
    with pytest.MonkeyPatch.context() as mp:
        rep = iter([None] + ['nœud devenu actif'] * 1000)
        mp.setattr(v, 'cluster', lambda pair=True: next(rep))
        assert v.crochet(['avant', 'kexec']) == 75 and v.en_pause() is None


def test_configuration_pas_enregistree(ici, capsys):
    ici.config = {'echec_enregistrement': {'erreur': 'x'}}
    assert v.crochet(['avant', 'kexec']) == 75 and v.en_pause() is None and 'pas enregistrée' in capsys.readouterr().out
    assert v.crochet(['avant', 'services']) == 0             # /etc ne bouge pas


@pytest.mark.parametrize('voie', ['services', 'kexec', 'complet'])
@pytest.mark.parametrize('geste', ['verifier', 'avant'])
def test_controle_en_panne_rien_n_est_coupe(ici, monkeypatch, voie, geste):
    """Jamais « voie suivante » : kexec couperait des partages que « services » laissait servis."""
    monkeypatch.setattr(v, '_zpool', lambda *a: 1 / 0)
    assert v.crochet([geste, voie]) == 75 and v.en_pause() is None


def test_moteur_injoignable(ici, monkeypatch):
    monkeypatch.setattr(v, 'MOTEUR', False)
    monkeypatch.setattr(agent, 'call', lambda *a, **k: (_ for _ in ()).throw(agent.AgentError('injoignable', 'unavailable')))
    assert v.crochet(['verifier', 'services']) == 75 and v.crochet(['verifier', 'complet']) == 75


@pytest.mark.parametrize('ou', ['_noter', '_poser', 'journal', '_ecrire'])
def test_disque_plein_ne_coupe_aucun_travail(ici, monkeypatch, ou):
    v._actives[1] = ('snapshot.run', time.monotonic())
    monkeypatch.setattr(v, ou, lambda *a, **k: (_ for _ in ()).throw(OSError(28, 'plein')))
    assert v.crochet(['verifier', 'complet']) == 75 and v.crochet(['avant', 'complet']) == 75 and v.en_pause() is None
    assert v.crochet(['verifier', 'services']) != 0 and v.crochet(['avant', 'services']) != 0 and v.en_pause() is None


def test_travail_bloque_plus_attendu(ici, monkeypatch):
    v._actives[1] = ('snapshot.run', time.monotonic() - v.OPERATION_MAX - 1)
    annoncer('envoi', travaux.DUREES['envoi'] + 60)
    assert v.crochet(['avant', 'services']) == 0 and any('tenu pour bloqué' in j for j in ici.journaux)


def test_interface_arretee_ou_dossier_piege(ici):
    annoncer('envoi')
    ici.etats['kstore-api.service'] = 'failed'
    assert v.crochet(['verifier', 'services']) == 0
    ici.etats.clear()
    os.rename(v.TRAVAUX_API[0], ici.tmp / 'ailleurs')
    os.symlink(ici.tmp / 'ailleurs', v.TRAVAUX_API[0])
    assert v._api() == (set(), set())


def test_raid_au_repos(ici, monkeypatch):
    occuper(ici, monkeypatch, 'raid')
    (ici.tmp / 'md0' / 'md' / 'sync_action').write_text('idle\n')
    assert v.occupe() == ([], [])


def test_verrou_de_replication_vu_sans_etre_pris(tmp_path):
    f = tmp_path / 'repl-x.lock'
    f.touch()
    assert v._verrous_tenus(str(tmp_path / 'repl-*.lock')) is False
    with open(f, 'w') as h:
        fcntl.flock(h, fcntl.LOCK_EX)
        assert v._verrous_tenus(str(tmp_path / 'repl-*.lock')) is True
    assert v._verrous_tenus(str(tmp_path / 'repl-*.lock')) is False


# ============================================================================================== pause toujours levée
@pytest.mark.parametrize('resultat', ['reussie', 'repli', 'retour', 'annulee'])
def test_apres_leve_toujours(ici, resultat):
    assert v.crochet(['avant', 'services']) == 0 and v.en_pause()
    assert v.crochet(['apres', 'services', resultat]) == 0 and v.en_pause() is None


def test_apres_jamais_appele(ici):
    v.crochet(['avant', 'services'])
    ici.etats['socle-voie.service'] = 'activating'
    assert v.reprendre() is False and v.en_pause()           # moteur relancé au milieu de la bascule : rien n'est touché
    ici.etats['socle-voie.service'] = 'inconnu'
    assert v.reprendre() is False and v.en_pause()
    ici.etats['socle-voie.service'] = 'inactive'
    ici.arret = 'stopping'
    assert v.reprendre() is False and v.en_pause()           # arrêt lancé : aucun travail ne recommence
    ici.arret = 'running'
    assert v.reprendre() is True and v.en_pause() is None and v.reprendre() is False


def test_pause_expire_seule(ici):
    v.crochet(['avant', 'services'])
    ici.t[0] += v.PAUSE_MAX + 1
    assert v.en_pause() is None
    ici.etats['socle-voie.service'] = 'activating'
    assert v.reprendre() is True and not Path(v.RUN, 'pause.json').exists()


@pytest.mark.parametrize('texte', ['', '{', '[]', '{"fin": "x"}', '{}'])
def test_pause_illisible_n_arrete_pas_kstore(ici, texte):
    os.makedirs(v.RUN)
    Path(v.RUN, 'pause.json').write_text(texte)
    assert v.en_pause() is None


# ============================================================================================== moteur
def test_moteur_ferme_aux_ecritures(ici, monkeypatch):
    faits = []
    monkeypatch.setitem(server.OPS, 'essai.ecrit', (True, lambda a: faits.append(v.operations()[0]['op']) or 'fait'))
    monkeypatch.setitem(server.OPS, 'essai.lit', (False, lambda a: v.operations()))
    fait = lambda op: server.executer(op, *server.OPS[op], {})  # noqa: E731
    assert fait('essai.ecrit') == 'fait' and faits == ['essai.ecrit'] and v.operations() == []
    v._poser('services', False)
    with pytest.raises(v.EnPause):
        fait('essai.ecrit')
    assert fait('essai.lit') == [] and v.operations() == []
    for op, ferme in (('repl.snap', False), ('ha.maintenance', False)):          # suite d'un travail commencé, cluster
        with v.operation(op, True):
            pass
    v._poser('services', True)
    for op in ('repl.snap', 'ha.maintenance', 'reboot', 'socle.nettoyage', 'appbackup.run'):
        with pytest.raises(v.EnPause), v.operation(op, True):
            pytest.fail(op)
    for op in v.LIBRES:                                      # dernière version signée de la configuration, alertes…
        with v.operation(op, True):
            assert v.operations() == []


def test_noms_d_operations_reels():
    noms = set(server.OPS)
    assert v.LIBRES <= noms and v.LONGUES <= noms and v.REDEMARRAGES <= noms and v.SUITES <= noms and set(v.NOMS) <= noms, \
        (v.LIBRES | v.LONGUES | v.REDEMARRAGES | v.SUITES | set(v.NOMS)) - noms


def test_annonce_avant_de_lire_la_pause(ici, monkeypatch):
    vus = []
    monkeypatch.setattr(v, 'en_pause', lambda: vus.append(list(v._actives.values())) and None)
    with v.operation('snapshot.run', True):
        pass
    assert vus[0][0][0] == 'snapshot.run'


def test_moteur_rend_une_erreur_reconnue(ici, monkeypatch):
    """Refus « pause » : 503 pour l'interface, jamais un échec obscur."""
    assert issubclass(v.EnPause, PlanError)
    e = agent.AgentError(v.REFUS, 'pause')
    monkeypatch.setattr(agent, 'call', lambda *a, **k: (_ for _ in ()).throw(e))
    with pytest.raises(main.HTTPException) as x:
        agent.http('snapshot.create')
    assert x.value.status_code == 503
    assert "'pause' if isinstance(e, voie.EnPause)" in inspect.getsource(server.Handler)


# ============================================================================================== minuteries
def test_minuterie_reportee_puis_relancee(ici, monkeypatch, capsys):
    appels = []
    monkeypatch.setattr(cli, 'call', lambda op, *a, **k: appels.append(op) or {'ok': True})
    ctl = lambda *a: (monkeypatch.setattr('sys.argv', ['kstore-ctl', *a]), monkeypatch.setattr(cli.os, 'geteuid', lambda: 0), cli.main())[2]  # noqa: E731
    v._poser('kexec', True)
    assert ctl('snapshot-run', 'horaire') == ctl('job-run', 'scrub') == ctl('recycle-purge') == ctl('appbackup-run') == ctl('repl-run', 'dist') == 0
    assert appels == []
    attendues = ['kstore-appbackup.service', 'kstore-job-scrub.service', 'kstore-recycle.service', 'kstore-replication-dist.service', 'kstore-snap-horaire.service']
    assert json.loads(Path(v.MINUTERIES).read_text()) == attendues
    os.unlink(Path(v.RUN, 'pause.json'))                     # kexec : /run neuf ; la liste est sur le disque de données
    ici.lances.clear()
    v.reprendre()
    assert [a[-1] for a in ici.lances if a[1] == 'start'] == attendues
    ici.lances.clear()
    v.reprendre()
    assert not [a for a in ici.lances if a[1] == 'start']
    assert ctl('snapshot-run', 'horaire') == 0 and appels == ['snapshot.run']


@pytest.fixture
def essai(ici, monkeypatch):
    """Appliance à deux images dont l'appli est à l'essai tant que e.oui est vrai."""
    e = types.SimpleNamespace(oui=True, epuises=False, systeme=False)
    monkeypatch.setattr(sk, 'actif', lambda: True)
    monkeypatch.setattr(sk, 'socle', lambda: types.SimpleNamespace(
        en_essai=lambda: e.systeme, essais_epuises=lambda: e.epuises, deux_images=lambda: True,
        _couches=lambda: types.SimpleNamespace(essai_en_cours=lambda: 'x' if e.oui else None)))
    return e


def test_essai_minuteries_reportees_sauf_la_replication(ici, essai):
    v.suspendre_essai()
    assert not v.en_pause() and v.en_essai()
    assert v.reporter('kstore-snap-horaire.service') and v.reporter('kstore-recycle.service')
    assert not v.reporter('kstore-replication-dist.service')
    with v.operation('snapshot.create', True), v.operation('ha.switchover', True):     # le moteur reste ouvert
        pass
    # réplication reportée par la pause d'avant la bascule : elle repart dès la levée, le reste attend la confirmation
    v._poser('services', True)
    assert v.reporter('kstore-replication-dist.service')
    ici.lances.clear()
    v.lever()
    assert [a[-1] for a in ici.lances if a[1] == 'start'] == ['kstore-replication-dist.service']
    assert json.loads(Path(v.MINUTERIES).read_text()) == ['kstore-recycle.service', 'kstore-snap-horaire.service']
    v.lever_essai()                                          # pas encore confirmée : rien ne bouge
    assert v.en_essai()
    essai.oui = False
    ici.lances.clear()
    v.lever_essai()
    v.reprendre()
    assert [a[-1] for a in ici.lances if a[1] == 'start'] == ['kstore-recycle.service', 'kstore-snap-horaire.service']
    assert not v.en_essai() and not Path(v.MINUTERIES).exists()


def test_essai_borne_et_illisible(ici, essai, monkeypatch):
    v.suspendre_essai()
    ici.t[0] += v.ESSAI_MAX - 1
    v.suspendre_essai()                                      # moteur relancé : la fin ne recule pas
    assert v.en_essai()
    ici.t[0] += 2
    v.suspendre_essai()
    assert not v.en_essai() and not v.reporter('kstore-recycle.service')
    essai.oui, essai.systeme = False, True
    assert v.a_l_essai()
    essai.epuises = True                                     # dernier recours : cette version reste, rien à attendre
    assert not v.a_l_essai()
    monkeypatch.setattr(sk, 'socle', lambda: 1 / 0)
    assert v.a_l_essai()
    monkeypatch.setattr(sk, 'actif', lambda: False)          # hors appliance
    assert not v.a_l_essai()


def test_essai_interface_refuse_les_seuls_travaux_sur_les_donnees(page, tmp_path, monkeypatch):
    f = tmp_path / 'essai-api.json'
    monkeypatch.setattr(travaux, 'ESSAI', str(f))
    f.write_text(json.dumps({'fin': time.clock_gettime(time.CLOCK_BOOTTIME) + 600}))
    r = page.c.post('/api/snapshots', json={})
    assert r.status_code == 503 and r.headers['Retry-After'] == '60' and r.json()['detail'] == v.ESSAI
    assert page.c.post('/api/socle/integrite').status_code != 503
    f.unlink()
    assert page.c.post('/api/snapshots', json={}).status_code != 503


def test_essai_ni_replication_ni_haute_disponibilite():
    routeurs = (main.router, main.vsphere.router, main.appbackup.router, main.acces.router, main.socle.router, main.majcluster.router)
    chemins = {x.path for r in routeurs for x in r.routes if x.methods - {'GET', 'HEAD'}}
    vus = {c for c in chemins if main.DONNEES.fullmatch(c)}
    assert not [c for c in vus if re.search(r'/(ha|repl|network|socle|immuable|setup|login)\b', c)], vus
    for c in ('/api/apply', '/api/snapshots', '/api/snapshots/rollback', '/api/storage/expand', '/api/storage/jobs/{name}/run', '/api/disks/wipe',
              '/api/v1/appbackup/run', '/api/v1/vsphere/datastores', '/api/agregat/redimensionner', '/api/updates/apply', '/api/config/import'):
        assert c in vus, c


def test_minuteries_gardees_si_systemd_est_muet(ici, monkeypatch):
    v._poser('services', True)
    v.reporter('kstore-snap-a.service')
    v.reporter('kstore-snap-b.service')
    vrai, muet = v.subprocess.run, [True]

    def run(a, **k):
        if muet[0] and a[-1] == 'kstore-snap-b.service':
            raise subprocess.TimeoutExpired(a, 1)
        return vrai(a, **k)
    v.subprocess.run = run
    v.lever()
    assert json.loads(Path(v.MINUTERIES).read_text()) == ['kstore-snap-b.service']
    muet[0] = False
    ici.lances.clear()
    v.reprendre()
    assert [a[-1] for a in ici.lances] == ['kstore-snap-b.service'] and not os.path.exists(v.MINUTERIES)


def test_minuterie_jamais_relancee_deux_fois(ici, monkeypatch):
    """Disque plein (liste pas réécrite) puis systemd muet : celles déjà lancées ne repartent pas."""
    v._poser('services', True)
    for x in 'ab':
        v.reporter(f'kstore-snap-{x}.service')
    os.unlink(Path(v.RUN, 'pause.json'))
    vrai, muet = v.subprocess.run, [True]

    def run(a, **k):
        if muet[0] and a[-1] == 'kstore-snap-b.service':
            raise subprocess.TimeoutExpired(a, 1)
        return vrai(a, **k)
    v.subprocess.run = run
    with monkeypatch.context() as mp:
        mp.setattr(v, '_ecrire', lambda *a: (_ for _ in ()).throw(OSError(28, 'plein')))
        v.relancer()
        muet[0] = False
        v.relancer()
    assert [a[-1] for a in ici.lances if a[1] == 'start'] == ['kstore-snap-a.service', 'kstore-snap-b.service'] and not v._lancees


def _releve(vrai, monkeypatch, en_echec):
    """Vrai code du socle livré et vrais fichiers d'unité de kstore ; une seule unité en échec, les autres dans leur état normal."""
    def show(a, **k):
        p, u = a[3:]
        lu = dict(re.findall(r'(?m)^(Type|RemainAfterExit)=(\S+)', (SYSTEMD / u).read_text()))
        ponctuel = lu.get('Type') == 'oneshot' and lu.get('RemainAfterExit') != 'yes'
        r = {'ActiveState': 'failed' if u == en_echec else 'inactive' if ponctuel else 'active', 'LoadState': 'loaded',
             'Type': lu.get('Type', ''), 'RemainAfterExit': lu.get('RemainAfterExit', 'no')}[p]
        return subprocess.CompletedProcess(a, 0, r + '\n', '')
    V = vrai._voies()
    monkeypatch.setattr(V.S, 'run', show)
    return V._releve(V._unites(app_conf()))


@pytest.mark.parametrize('unite', ['kstore-recycle.service', 'kstore-appbackup.service', 'kstore-coupure-maj.service'])
def test_travail_planifie_en_echec_n_ecarte_pas_services(vrai, monkeypatch, unite):
    a_arreter, actives, raison = _releve(vrai, monkeypatch, unite)
    assert raison is None and unite in a_arreter and unite not in actives and 'kstore-agent.service' in actives


@pytest.mark.parametrize('unite', ['kstore-api.service', 'kstore-agent.service', 'kstore-ha.service', 'kstore-s3.service',
                                   'kstore-coupure.service', 'kstore-recycle.timer'])
def test_service_en_echec_ecarte_services(vrai, monkeypatch, unite):
    assert unite in _releve(vrai, monkeypatch, unite)[2]


def test_minuterie_reportee_de_nouveau_repart(ici):
    """Lancée et sortie de la liste, puis reportée par une nouvelle mise en service pendant que systemd était muet pour la suivante."""
    v._poser('services', True)
    for x in 'ab':
        v.reporter(f'kstore-snap-{x}.service')
    os.unlink(Path(v.RUN, 'pause.json'))
    vrai, muet = v.subprocess.run, [True]

    def run(a, **k):
        if muet[0] and a[-1] == 'kstore-snap-b.service':
            raise subprocess.TimeoutExpired(a, 1)
        return vrai(a, **k)
    v.subprocess.run = run
    v.relancer()
    v._poser('services', True)
    v.reporter('kstore-snap-a.service')
    os.unlink(Path(v.RUN, 'pause.json'))
    muet[0] = False
    v.relancer()
    assert [a[-1] for a in ici.lances if a[1] == 'start'] == [f'kstore-snap-{x}.service' for x in 'aab']


def test_minuterie_pas_relancee_quand_le_disque_est_en_lecture_seule(ici, monkeypatch):
    v._poser('services', True)
    v.reporter('kstore-snap-a.service')
    os.unlink(Path(v.RUN, 'pause.json'))
    with monkeypatch.context() as mp:
        for f in ('unlink', 'replace', 'open'):
            vrai = getattr(os, f)
            mp.setattr(os, f, lambda p, *a, _v=vrai, **k: (_ for _ in ()).throw(OSError(30, 'lecture seule'))
                       if str(v.MINUTERIES) in (str(p), *map(str, a[:1])) and _v.__name__ != 'open' else _v(p, *a, **k))
        for _ in range(3):
            v.relancer()
    assert [a[-1] for a in ici.lances if a[1] == 'start'] == ['kstore-snap-a.service'] and v._lancees
    v.relancer()
    assert not os.path.exists(v.MINUTERIES) and not v._lancees


def test_operation_reportee_entre_deux_lectures(ici, monkeypatch):
    v._actives[1] = ('snapshot.run', time.monotonic())
    monkeypatch.setattr(v, 'REPORTEES', lambda: (v._actives.clear(), ['snapshot.run'])[1])
    assert v.operations()
    monkeypatch.setattr(v, 'REPORTEES', lambda: (v._actives.update({2: ('snapshot.run', time.monotonic())}), [])[1])
    assert v.operations()


def test_minuterie_ne_relance_pas_l_ancien_moteur():
    assert not re.search(r'(?m)^(Requires|Wants|BindsTo)=.*kstore-agent', (SYSTEMD / 'kstore-appbackup.service').read_text())


def test_minuterie_refusee_par_le_moteur_entre_temps(ici, monkeypatch):
    def refuse():
        v._poser('services', True)
        raise SystemExit('erreur (pause)')
    assert cli._minuterie('kstore-snap-a', refuse) == 0 and 'kstore-snap-a.service' in Path(v.MINUTERIES).read_text()
    v.lever()
    with pytest.raises(SystemExit):
        cli._minuterie('kstore-snap-a', lambda: (_ for _ in ()).throw(SystemExit('vrai échec')))


def test_minuterie_disque_plein_ou_nom_piege(ici, monkeypatch):
    v._poser('services', True)
    vrai = v._ecrire
    monkeypatch.setattr(v, '_ecrire', lambda p, d, m: (_ for _ in ()).throw(OSError(28, 'plein')) if p == v.MINUTERIES else vrai(p, d, m))
    assert v.reporter('kstore-snap-a.service') is True
    with monkeypatch.context() as mp, pytest.raises(PlanError):
        mp.setattr(v, '_ecrire', lambda *a: (_ for _ in ()).throw(OSError(28, 'plein')))
        v.reporter('kstore-snap-b.service')                  # /run plein aussi : l'unité échoue et le dit
    assert v.reporter('ssh.service') is False and v.reporter('kstore-snap-a.service;x') is False
    Path(v.RUN, 'minuteries.json').write_text(json.dumps(['kstore-snap-a.service', 'ssh.service', 3, '--now']))
    ici.lances.clear()
    v.lever()
    assert [a[-1] for a in ici.lances] == ['kstore-snap-a.service']


def test_replication_refusee_apres_le_verrou(ici, monkeypatch, tmp_path):
    vrai = open
    monkeypatch.setattr(repl, 'open', lambda p, m='r': vrai(tmp_path / os.path.basename(p), m), raising=False)
    monkeypatch.setattr(repl.os, 'makedirs', lambda *a, **k: None)
    v._ecrire(os.path.join(v.RUN, 'pause.json'), {'fin': 1e12}, 0o644) if os.path.isdir(v.RUN) else (os.mkdir(v.RUN), v._poser('services', False))
    with pytest.raises(v.EnPause), repl._Verrou('vol'):
        pytest.fail('réplication commencée')
    os.unlink(Path(v.RUN, 'pause.json'))
    with repl._Verrou('vol'):                                # verrou rendu par le refus
        pass


def test_reception_refusee_pendant_la_pause(ici, monkeypatch, capsys):
    v._poser('services', False)
    monkeypatch.setattr(replserve.syslog, 'syslog', lambda *a: None)
    with pytest.raises(SystemExit):
        replserve.main(['source'])
    assert v.REFUS in capsys.readouterr().err


# ============================================================================================== S3
def test_s3_plus_ancienne_requete(tmp_path, monkeypatch):
    f = tmp_path / 'requetes'
    monkeypatch.setattr(s3gw, 'REQUETES', str(f))
    p = object.__new__(s3gw.Passerelle)
    p._numero, p._en_cours = 0, {}
    t = [1000.0]
    monkeypatch.setattr(s3gw, 'time', types.SimpleNamespace(clock_gettime=lambda c: t[0], CLOCK_BOOTTIME=0))
    a = p._debut()
    t[0] = 1050.0
    b = p._debut()
    assert f.stat().st_mtime == 1000
    p._fin(a)
    assert f.stat().st_mtime == 1050
    t[0] += s3gw.FIGEE + 1                                   # requête figée : ne cache pas la suivante
    c = p._debut()
    assert f.stat().st_mtime == t[0] and s3gw.FIGEE + s3gw.PURGE_PERIODE < v.S3_MAX
    p._fin(c)
    assert f.stat().st_mtime == 1050
    p._fin(b)
    assert f.stat().st_mtime == 0
    monkeypatch.setattr(s3gw, 'REQUETES', '/nonexistent/x')
    p._fin(p._debut())                                       # hors appliance ou /run plein : la requête est servie


def test_s3_courte_requete_ne_retient_rien(ici):
    Path(v.S3_REQUETES).touch()
    os.utime(v.S3_REQUETES, (0, 0))
    v._poser('services', True)
    assert v._s3() == (False, False)                         # aucune requête
    v._poser('services', False)
    dater(v.S3_REQUETES, 2)
    assert v._s3() == (False, False)
    v._poser('services', True)
    assert v._s3() == (True, False)                          # pause fermée : la fin de toutes est attendue
    v._poser('services', False)
    dater(v.S3_REQUETES, v.S3_COURTE + 1)
    assert v._s3() == (True, False)
    dater(v.S3_REQUETES, v.S3_MAX + 1)
    assert v._s3() == (False, True)
    assert 'RuntimeDirectory=kstore-s3\n' in (SYSTEMD / 'kstore-s3.service').read_text()


def test_s3_dernieres_requetes_attendues_nouvelles_refusees(ici):
    Path(v.S3_REQUETES).touch()
    dater(v.S3_REQUETES, 1)
    vus = []

    def tour():
        vus.append((posee()['ferme'], os.path.exists(v.S3_FERME)))
        if len(vus) == 4:
            os.utime(v.S3_REQUETES, (0, 0))
    ici.tour = tour
    assert v.crochet(['avant', 'services']) == 0 and vus == [(True, True)] * 4
    v.crochet(['apres', 'services', 'reussie'])
    assert not os.path.exists(v.S3_FERME)
    dater(v.S3_REQUETES, 1)
    ici.tour = lambda: None
    assert v.crochet(['avant', 'services']) == 75 and not os.path.exists(v.S3_FERME) and v.en_pause() is None


def test_s3_refuse_pendant_la_bascule(tmp_path, monkeypatch):
    f, vus, envois = tmp_path / 'ferme.json', [], []
    monkeypatch.setattr(s3gw, 'FERME', str(f))
    monkeypatch.setattr(s3gw, 'REQUETES', str(tmp_path / 'requetes'))
    p = object.__new__(s3gw.Passerelle)
    p._numero, p._en_cours, p.journal = 0, {}, lambda m: None
    p.config = lambda: vus.append(dict(p._en_cours)) or (_ for _ in ()).throw(s3gw.S3Erreur('AccessDenied', 'x'))
    scope = {'type': 'http', 'method': 'PUT', 'path': '/b/c', 'query_string': b'', 'headers': []}

    async def send(m):
        envois.append(m)
    import asyncio
    asyncio.run(p(scope, None, send))
    assert envois[0]['status'] == 403 and len(vus) == 1 and len(vus[0]) == 1
    f.write_text(json.dumps({'fin': time.clock_gettime(time.CLOCK_BOOTTIME) + 60}))
    envois.clear()
    asyncio.run(p(scope, None, send))
    assert envois[0]['status'] == 503 and (b'retry-after', b'30') in envois[0]['headers'] and len(vus) == 1 and p._en_cours == {}
    f.write_text(json.dumps({'fin': 1}))                     # expirée
    asyncio.run(p(scope, None, send))
    assert len(vus) == 2


# ============================================================================================== pools, réception, tâches reportées
@pytest.mark.parametrize('sortie', [RuntimeError('zpool status : code 1'), '', '{', '{"pools": {}}', '{"pools": {"tank": {}}}'])
def test_zfs_illisible_jamais_rien_en_cours(ici, monkeypatch, sortie):
    def zpool(*a):
        if a[0] == 'list':
            return 'tank\n'
        if isinstance(sortie, Exception):
            raise sortie
        return sortie
    monkeypatch.setattr(v, '_zpool', zpool)
    assert v.crochet(['avant', 'services']) == 75 and v.en_pause() is None


def test_zpool_code_non_nul(monkeypatch):
    monkeypatch.setattr(v, 'subprocess', types.SimpleNamespace(run=lambda a, **k: subprocess.CompletedProcess(a, 1, '', '')))
    with pytest.raises(RuntimeError):
        v._zpool('list')


def test_zfs_scrub_fini_ou_extension(ici):
    ici.pools = {'tank': {'state': 'ONLINE', 'scan_stats': {'state': 'FINISHED', 'function': 'SCRUB'}, 'checkpoint_stats': {'state': 1}}, 'neuf': {'state': 'ONLINE'}}
    assert v.occupe() == ([], [])
    ici.pools['tank']['raidz_expand_stats'] = {'state': 'SCANNING'}
    assert v.occupe() == (['pool tank : raidz_expand en cours'], [])


def test_reception_de_fichiers_vue_jusqu_au_bout(ici, monkeypatch, tmp_path):
    """rsync tourne sous kstore.replserve (visible), puis la source se reconnecte pour valider."""
    import glob
    vus = []
    os.mkdir(v.RUN)
    monkeypatch.setattr(v, 'glob', glob)
    monkeypatch.setattr(replserve.subprocess, 'run', lambda a, **k: vus.append(a[0]) or subprocess.CompletedProcess(a, 0))
    assert v._reception() is False
    assert replserve._rsync('rsync --server . files/vol/x', 'src', None, str(tmp_path / 'recu')) == 0 and vus == ['/usr/bin/rrsync']
    assert v._reception() is True and v.crochet(['verifier', 'services']) == 75
    ici.t[0] += v.VALIDATION + 1
    assert v._reception() is False                           # source partie : plus attendue
    v.reception_a_valider('src', 'vol')
    v.reception_validee('src', 'vol')
    assert v._reception() is False
    assert 'execve(' not in inspect.getsource(replserve)


def test_validation_d_un_transfert_fini_permise(ici, monkeypatch, capsys):
    monkeypatch.setattr(replserve.syslog, 'syslog', lambda *a: None)
    monkeypatch.setenv('SSH_ORIGINAL_COMMAND', 'files-commit vol 1 3')
    monkeypatch.setattr(repl, 'sources', lambda: [])
    for ferme, dit in ((False, 'non appairée'), (True, v.REFUS)):
        v._poser('services', ferme)
        with pytest.raises(SystemExit):
            replserve.main(['source'])
        assert dit in capsys.readouterr().err


def test_tache_reportee_en_memoire(ici, monkeypatch):
    """Snapshot tombé pendant une autre opération, gardé en mémoire par le moteur : compté, jamais lancé pause fermée, jamais perdu."""
    faits = []
    monkeypatch.setattr(v, 'REPORTEES', server._ops_reportees)
    monkeypatch.setattr(server, '_reportees', {'k': ('snapshot.run', None, {})})
    monkeypatch.setattr(server, '_fond', lambda op, fn, a: faits.append([o['op'] for o in v.operations()]))
    assert v.crochet(['verifier', 'services']) == 75
    v._poser('services', True)
    server._relancer_reportees(0)
    assert faits == [] and list(server._reportees) == ['k'] and v.operations()[0]['op'] == 'snapshot.run'
    v._poser('services', False)                              # travail commencé avant : il finit, le crochet l'attend
    server._relancer_reportees(0)
    assert faits and set(faits[0]) == {'snapshot.run'} and server._reportees == {} and v.operations() == []


def test_fichier_piege_par_le_service(ici, tmp_path):
    os.mkfifo(majcluster.ETAT)
    assert v._lire(majcluster.ETAT) == {} and v.occupe() == ([], [])
    os.symlink('/etc/hostname', tmp_path / 'lien')
    assert v._lire(str(tmp_path / 'lien')) == {}


# ============================================================================================== santé et partages
@pytest.fixture
def sante(ici, monkeypatch):
    h = {'version': __version__, 'agent': 'ok', 'coupee': False}
    h['moteur'] = __version__
    monkeypatch.setattr(agent, 'call', lambda op, *a, **k: {'version': h['moteur']})
    monkeypatch.setattr(sk, 'sante', lambda: {k: x for k, x in h.items() if k != 'moteur'})
    monkeypatch.setattr(sk, 'time', types.SimpleNamespace(time=lambda: ici.t[0], sleep=lambda s: ici.t.__setitem__(0, ici.t[0] + s)))
    return h


def test_sain_compare_la_version(ici, sante, capsys):
    sante['version'] = '0.0.9'
    assert sk.sain(20) == 1 and 'version servie 0.0.9' in capsys.readouterr().out
    sante.update(version=__version__, moteur='0.0.9')        # ancien moteur resté derrière la nouvelle interface
    assert sk.sain(20) == 1 and 'moteur 0.0.9' in capsys.readouterr().out
    sante['moteur'] = __version__
    assert sk.sain(20) == 0 and ici.alertes[-1][:2] == (v.ALERTE, 'ok')


def test_partage_perdu_version_malade(ici, sante, capsys):
    """L'ancienne version revient alors (socle_voies._services) ; le contrôle ne dure pas les 15 minutes."""
    v.crochet(['avant', 'services'])
    ici.partages.remove('iscsi a')
    t = ici.t[0]
    assert sk.sain() == 1 and 'partages perdus : iscsi a' in capsys.readouterr().out and ici.t[0] - t < 300
    ici.partages += ['iscsi a', 'iscsi b']
    assert sk.sain() == 0                                    # un partage de plus n'est pas une perte
    v.crochet(['apres', 'services', 'reussie'])
    ici.partages.clear()
    assert sk.sain() == 0                                    # hors d'une mise en service : rien à comparer


def test_partages_releves(tmp_path):
    """Forme lue : /var/lib/nfs/etab et configfs, options retirées (un fsid de plus n'est pas un partage perdu)."""
    s = inspect.getsource(v.partages)
    for x in ('/var/lib/nfs/etab', '/sys/kernel/config/target/iscsi', '/sys/kernel/config/nvmet', 'SERVICES_PARTAGES'):
        assert x in s
    assert re.split(r'\(', '/srv/a\t192.0.2.0/24(rw,sync)', maxsplit=1)[0] == '/srv/a\t192.0.2.0/24'
    assert isinstance(v.partages(), list)


# ============================================================================================== mise à jour retenue
def test_retenue_plus_d_un_jour(ici):
    ici.cluster = ha_voie.HORS
    v.crochet(['verifier', 'services'])
    ici.t[0] += 20 * 3600
    v.crochet(['verifier', 'services'])
    assert not ici.alertes
    ici.t[0] += 5 * 3600
    v.crochet(['verifier', 'services'])
    code, niveau, msg = ici.alertes[-1]
    fr, en = msg.split('\n')
    assert (code, niveau) == (v.ALERTE, 'warn') and ha_voie.HORS in fr and 'not in maintenance' in en
    ici.cluster = None
    assert v.crochet(['avant', 'services']) == 0 and ici.alertes[-1][:2] == (v.ALERTE, 'ok')


def test_retenue_oubliee_apres_un_moment_libre(ici):
    ici.cluster = ha_voie.HORS
    v.crochet(['verifier', 'services'])
    ici.cluster = None
    v.crochet(['verifier', 'services'])
    ici.cluster = ha_voie.HORS
    ici.t[0] += 30 * 3600
    v.crochet(['verifier', 'services'])
    assert not ici.alertes


def test_alertes_du_socle_acceptees(tmp_path, monkeypatch):
    """« Nettoyage non fait », mise en service en échec, mise à jour retenue : enregistrées et titrées, quel que soit le mot du niveau."""
    monkeypatch.setattr(alertes, 'SOURCES_DIR', str(tmp_path / 'a'))
    for code in ('socle-nettoyage', 'socle-voie', 'socle-voie-nextroot', v.ALERTE):
        for niveau in ('warn', 'warning', 'danger'):
            assert cli._socle(['socle-alerte', code, niveau, 'texte']) == 0
            d = json.loads((tmp_path / 'a' / f'{code}.json').read_text())
            assert d['title'] != 'Système immuable' and d['level'] == ('danger' if niveau == 'danger' else 'warn')
    assert [a['key'] for a in v.alertes()] == [v.ALERTE]
    assert [p['params']['title'] for p in alertes.problemes_sources()].count('Redémarrage « nettoyage » non fait') == 1
    cli._socle(['socle-alerte', v.ALERTE, 'ok', ''])
    assert v.alertes() == []


# ============================================================================================== enchaînement par le vrai socle
class Banc:
    """decider / executer de socle_voies.py, tels quels ; systemd, noyau et images sont simulés, le crochet est celui de kstore."""
    TimeoutExpired, DEVNULL, SubprocessError = subprocess.TimeoutExpired, subprocess.DEVNULL, subprocess.SubprocessError

    def __init__(self, s, tmp, mp):
        V, self.gestes, self.panne = s._voies(), [], None
        self.V = V
        mp.setattr(s, 'run', lambda *a, **k: subprocess.CompletedProcess(a, 0, '', ''))
        mp.setattr(s, 'os_release', lambda: {})
        mp.setattr(s, 'redemarrer_complet', lambda: self.gestes.append('REDEMARRAGE COMPLET') or 0)
        mp.setattr(V, 'subprocess', self)
        mp.setattr(V, '_systemctl', lambda *a, **k: 1)
        mp.setattr(V, 'cible', lambda: {'couche': 'appli', 'nom': 'kstore', 'de': '1.0.0', 'version': '1.0.1', 'paire': ('0.0.2', '1.0.1')})
        mp.setattr(V, 'examiner', lambda c: contextlib.nullcontext({'roothash': 'a' * 64, 'racine': str(tmp)}))
        for f in ('raison_commune', 'raison_image', 'raison_services', 'raison_kexec', '_verifier_nextroot_libre'):
            mp.setattr(V, f, lambda *a: None)
        for nom in ('_services', '_soft', '_kexec'):
            mp.setattr(V, nom, self.voie(nom))

    def voie(self, nom):
        def f(d, c, x):
            self.gestes.append(f'{nom} fermé {posee()["ferme"]}')
            if self.panne:
                raise self.V.Echec(self.panne)
            self.V.etape(d, 'bascule')
        return f

    def run(self, argv, **k):
        assert argv[0] == CTL
        s = io.StringIO()
        with contextlib.redirect_stdout(s):
            rc = cli._socle(argv[1:])
        self.gestes.append(' '.join(argv[2:]) + f' -> {rc}')
        return subprocess.CompletedProcess(argv, rc, s.getvalue(), '')

    def lancer(self, voie=None):
        r = self.V.activer(voie, 'admin')
        self.gestes.clear()
        return self.V.executer(r['id'])


@pytest.fixture
def banc(ici, vrai, monkeypatch, tmp_path):
    return Banc(vrai, tmp_path, monkeypatch)


def test_bascule_par_le_vrai_socle(banc):
    r = banc.lancer()
    assert r['voie'] == 'services' and banc.gestes == ['verifier services -> 0', 'avant services -> 0', '_services fermé True']


def test_soft_reboot_jamais_choisi(banc):
    d = banc.V.decider(banc.V.cible(), {'racine': '/', 'roothash': 'a' * 64}, 'soft-reboot')
    assert d['voie'] != 'soft-reboot' and ('soft-reboot', True) in [(e['voie'], 'SOCLE_VOIES' in str(e['raison'])) for e in d['ecartees']]


def test_noeud_qui_sert_rien_n_est_fait(banc, ici):
    """Pas même un redémarrage complet : c'est à l'administrateur de le demander."""
    r = banc.V.activer(None, 'admin')
    ici.cluster = ha_voie.HORS
    banc.gestes.clear()
    banc.V.executer(r['id'])
    s = banc.V.suivi()
    assert s['resultat'] == 'annulee' and 'maintenance' in s['raison']
    assert v.en_pause() is None and not any(g.startswith(('_', 'REDEM')) for g in banc.gestes)


def test_voie_en_echec_redemarrage_complet(banc):
    banc.panne = 'service malade'
    r = banc.lancer()
    assert banc.gestes[-2:] == ['_services fermé True', 'REDEMARRAGE COMPLET'] and r['voie'] == 'complet'


# ============================================================================================== travaux annoncés par l'interface
@pytest.fixture
def pause_api(tmp_path, monkeypatch):
    p = tmp_path / 'pause-api.json'
    monkeypatch.setattr(travaux, 'PAUSE', str(p))
    monkeypatch.setattr(travaux, '_dossiers', ())
    monkeypatch.setattr(travaux, 'RAM', str(tmp_path / 'ram'))
    (tmp_path / 'ram').mkdir()
    monkeypatch.setattr(sk, 'actif', lambda: True)
    travaux.demarrer(str(tmp_path / 'api'))
    return types.SimpleNamespace(d=tmp_path / 'ram' / 'travaux', repli=tmp_path / 'api' / 'travaux',
                                 poser=lambda: p.write_text(json.dumps({'fin': time.clock_gettime(time.CLOCK_BOOTTIME) + 600})), lever=p.unlink)


def test_travail_annonce_puis_retire(pause_api):
    with travaux.en_cours('envoi'):
        assert [x.name.split('-')[0] for x in pause_api.d.iterdir()] == ['envoi']
    assert list(pause_api.d.iterdir()) == []
    with pytest.raises(ZeroDivisionError), travaux.en_cours('requete'):
        1 / 0
    assert list(pause_api.d.iterdir()) == []
    pause_api.poser()
    with pytest.raises(travaux.EnPause), travaux.en_cours('envoi'):
        pytest.fail('commencé')
    with travaux.en_cours('tache', refuser=False):           # requête déjà acceptée : va au bout, vue par le moteur
        assert len(list(pause_api.d.iterdir())) == 1


def test_annonce_en_ram_sinon_sur_le_disque(pause_api, monkeypatch):
    vrai = os.open
    with travaux.en_cours('tache'):
        assert len(list(pause_api.d.iterdir())) == 1 and not pause_api.repli.exists()
    monkeypatch.setattr(travaux.os, 'open', lambda p, *a: (_ for _ in ()).throw(OSError(28, 'plein')) if '/ram/' in p else vrai(p, *a))
    with travaux.en_cours('tache'):
        assert len(list(pause_api.repli.iterdir())) == 1


def test_disque_plein_le_travail_se_fait(pause_api, monkeypatch):
    monkeypatch.setattr(travaux.os, 'makedirs', lambda *a, **k: (_ for _ in ()).throw(OSError(28, 'plein')))
    faits = []
    with travaux.en_cours('requete'):
        faits.append(1)
    assert faits == [1]


def test_restes_pieges_effaces(tmp_path, monkeypatch):
    monkeypatch.setattr(travaux, '_dossiers', ())
    monkeypatch.setattr(travaux, 'RAM', str(tmp_path / 'ram'))
    (tmp_path / 'precieux').mkdir()
    (tmp_path / 'precieux' / 'a').touch()
    os.symlink(tmp_path / 'precieux', tmp_path / 'travaux')
    travaux.demarrer(str(tmp_path))
    assert (tmp_path / 'precieux' / 'a').exists() and not os.path.lexists(tmp_path / 'travaux')


def test_noms_communs():
    assert set(v.API) == set(travaux.DUREES) and '/run/kstore/pause.json' == travaux.PAUSE == f'{v.RUN}/pause.json'
    assert v.TRAVAUX_API == (f'{travaux.RAM}/travaux', '/var/lib/kstore/travaux')
    assert 'RuntimeDirectory=kstore-api\n' in (SYSTEMD / 'kstore-api.service').read_text() and s3gw.FERME == v.S3_FERME and s3gw.REQUETES == v.S3_REQUETES


# ============================================================================================== page (vraie API, vrai contrôle des droits)
U = '/api/v1/immuable'
HOTE = socket.gethostname()
PREUVE = {'machine': HOTE, 'secret': MDP}


@pytest.fixture
def page(enrolee, monkeypatch, tmp_path):  # noqa: F811
    m = enrolee
    monkeypatch.setattr(travaux, 'PAUSE', str(tmp_path / 'pause-api.json'))
    monkeypatch.setattr(v, '_etat_service', lambda u: 'inactive')
    monkeypatch.setattr(v, '_actives', {})
    monkeypatch.setattr(v, 'RUN', str(tmp_path / 'run-kstore'))
    c = m.demarrer()
    monkeypatch.setattr(travaux, '_dossiers', ())
    monkeypatch.setattr(travaux, 'RAM', str(tmp_path / 'ram'))
    travaux.demarrer(str(m.var))                             # fait par main._demarrage dans le service
    assert entrer(c).status_code == 200
    m.faits, m.occupe, moteur = [], [], agent.call

    def confirmer(conf, action):
        if not isinstance(conf, dict) or conf.get('machine') != HOTE or not confirmation.verifier(conf.get('utilisateur'), conf.get('secret'), conf):
            raise m.socle.SocleErreur(f'{action} : confirmation refusée par le moteur root')
        m.faits.append(action)
    for nom, f in {'confirmer': confirmer, 'voie_etat': lambda: {'attente': None, 'suivi': None, 'kexec_materiel': None},
                   'voie_decision': lambda voie: {'voie': voie or 'services', 'raison': '', 'ecartees': []},
                   'maj_activer': lambda voie, c: confirmer(c, 'mise en service') or {'id': '1', 'voie': voie},
                   'redemarrage_complet': lambda c: confirmer(c, 'redémarrage complet') or {'resultat': 'redémarrage'},
                   'reglages_appliquer': lambda: None}.items():
        monkeypatch.setattr(m.socle, nom, f, raising=False)
    monkeypatch.setattr(m.socle, 'REGLAGES', str(tmp_path / 'reglages.json'))
    monkeypatch.setattr(v, 'cluster', lambda pair=True: None)
    monkeypatch.setattr(v, 'occupe', lambda: (list(m.occupe), []))
    monkeypatch.setattr(server, '_releve', {'t': 0.0, 'occupe': [], 'bloques': [], 'fil': None})
    monkeypatch.setattr(api_socle, 'enregistrer', lambda *a: None)

    def appel(op, args=None, actor='api', on_log=None, timeout=120):
        if not op.startswith(('socle.voie', 'socle.maj_activer', 'socle.redemarrage', 'socle.reglages')):
            return moteur(op, args, actor, on_log, timeout)
        mut, fn = server.OPS[op]
        try:
            return json.loads(json.dumps(server.executer(op, mut, fn, dict(json.loads(json.dumps(args or {})), _uid=990))))
        except (PlanError, m.socle.SocleErreur) as e:
            raise agent.AgentError(str(e), 'plan') from None
    monkeypatch.setattr(agent, 'call', appel)
    m.c = c
    return m


def test_page_etat_puis_activation_confirmee(page):
    page.occupe[:] = [v.EMISE]
    e = page.c.get(f'{U}/voie', headers={'X-Langue': 'en'}).json()
    assert e['occupe'] == ['replication to another machine in progress'] and e['pause'] is False, e
    assert page.c.post(f'{U}/voie/decision', json={'voie': None}).json()['voie'] == 'services'
    assert page.c.post(f'{U}/maj/activer', json={'voie': 'services'}).status_code == 400
    r = page.c.post(f'{U}/maj/activer', json={**PREUVE, 'voie': 'services', 'secret': 'faux-mot-de-passe'})
    assert r.status_code == 409 and page.faits == [], r.text
    r = page.c.post(f'{U}/maj/activer', json={**PREUVE, 'voie': 'services'})
    assert r.status_code == 200 and page.faits == ['mise en service'], r.text


def test_page_redemarrage_complet_toujours_possible(page, monkeypatch):
    page.occupe[:] = [v.EMISE]
    r = page.c.post(f'{U}/redemarrage', json=PREUVE, headers={'X-Langue': 'fr'})
    assert r.status_code == 409 and 'à confirmer' in r.json()['detail'] and page.faits == []
    assert page.c.post(f'{U}/redemarrage', json={**PREUVE, 'forcer': True}).status_code == 200 and page.faits == ['redémarrage complet']
    # contrôle en panne, verrou du moteur tenu par une opération bloquée : toujours possible
    monkeypatch.setattr(v, 'occupe', lambda: 1 / 0)
    assert page.c.post(f'{U}/redemarrage', json=PREUVE).status_code == 409
    with server.MUT:
        assert page.c.post(f'{U}/redemarrage', json={**PREUVE, 'forcer': True}).status_code == 200


@pytest.fixture
def protege(ici, monkeypatch):
    """Moteur de l'appliance, gestes du système notés."""
    ici.gestes, ici.libre = [], True

    @contextlib.contextmanager
    def verrou(attendre=True):
        assert attendre is False
        yield ici.libre
    monkeypatch.setattr(sk, 'actif', lambda: True)
    monkeypatch.setattr(sk, 'socle', lambda: types.SimpleNamespace(_verrou_maj=verrou, journal=lambda *a: None, config_courante=lambda: {},
                        redemarrage_complet=lambda c: ici.gestes.append('redemarrage_complet'), basculer=lambda *a: ici.gestes.append('basculer')))
    monkeypatch.setattr(server, '_confirmation', lambda a: {})
    monkeypatch.setattr(server.hacle, 'refuser_ouvert', lambda quoi: None)
    monkeypatch.setattr(system, 'reboot', lambda: ici.gestes.append('reboot'))
    monkeypatch.setattr(system, 'poweroff', lambda: ici.gestes.append('poweroff'))
    return ici


GESTES = {'socle.redemarrage_complet': {'forcer': True}, 'reboot': {}, 'poweroff': {}, 'socle.basculer': {'version': '0.0.1', 'couche': 'appli'}}


@pytest.mark.parametrize('op', GESTES)
def test_restauration_image_et_mise_en_service_jamais_interrompues(protege, op):
    def refuse(quoi):
        with pytest.raises(PlanError) as e:
            server.OPS[op][1](dict(GESTES[op]))
        assert str(e.value) == quoi + v.ATTENDRE and 'confirmer' not in str(e.value) and not protege.gestes
        assert v.en_anglais(str(e.value)).endswith('(stuck task: restart from the console)')
    for unite, quoi in (('kstore-appbackup-restore.service', v.RESTAURATION), ('kstore-appbackup-restore.timer', v.RESTAURATION),
                        ('kstore-socle-maj.service', v.MAJ)):
        protege.etats[unite] = 'activating'
        refuse(quoi)
        del protege.etats[unite]
    Path(appbackup.STAGE).touch()                                       # déposé, unité pas encore lancée
    refuse(v.RESTAURATION)
    os.utime(appbackup.STAGE, (time.time() - 3600,) * 2)                # reste d'une restauration interrompue : ne bloque pas
    v._poser('kexec', True)
    refuse(v.BASCULE)
    protege.t[0] += v.PAUSE_MAX + 1                                     # mise en service morte
    protege.libre = False                                               # image écrite depuis le shell de root
    refuse(v.MAJ)
    assert v.intouchables() == []
    protege.libre = True
    server.OPS[op][1](dict(GESTES[op]))
    assert protege.gestes == [op.removeprefix('socle.')]


def test_noeud_passif_et_travaux_ordinaires_inchanges(protege):
    """Ce qui ne fait qu'attendre se force toujours ; un nœud sans rien à protéger s'éteint comme avant."""
    protege.cluster = 'nœud actif'
    v._actives[1] = ('snapshot.run', time.monotonic())
    for op in ('poweroff', 'reboot', 'socle.redemarrage_complet'):
        server.OPS[op][1](dict(GESTES[op]))
    with pytest.raises(PlanError, match='à confirmer'):
        server.OPS['socle.redemarrage_complet'][1]({})
    assert len(protege.gestes) == 3


def test_verrou_des_images_illisible_n_empeche_rien(protege, monkeypatch):
    monkeypatch.setattr(sk, 'socle', lambda: types.SimpleNamespace(_verrou_maj=lambda **k: 1 / 0, journal=lambda *a: None))
    assert v.intouchables(verrou=True) == []


def test_page_restauration_dite_sans_proposer_de_forcer(page, monkeypatch):
    monkeypatch.setattr(v, '_restaure', lambda: True)
    e = page.c.get(f'{U}/voie', headers={'X-Langue': 'en'}).json()
    assert e['intouchables'] == ['restore in progress']
    r = page.c.post(f'{U}/redemarrage', json={**PREUVE, 'forcer': True}, headers={'X-Langue': 'en'})
    assert r.status_code == 409 and r.json()['detail'].startswith('restore in progress: wait for it to finish') and page.faits == []


def test_page_reglages_toujours_confirmes(page):
    voies = {'services': False, 'soft_reboot': False, 'kexec': True}
    assert page.c.put(f'{U}/voie/reglages', json={'voies': voies}).status_code == 400
    r = page.c.put(f'{U}/voie/reglages', json={**PREUVE, 'voies': voies})
    assert r.status_code == 200 and r.json()['voies']['services'] is False and page.faits == ['réglages de la mise en service'], r.text
    r = page.c.put('/api/socle/reglages', json={'reglages': {'voies': {'services': True}}})
    assert r.status_code == 400 and 'confirmation' in r.text and len(page.faits) == 1      # par l'autre page non plus


def test_page_jeton_refuse_et_session_oidc(page, monkeypatch):
    monkeypatch.setattr(api_socle, 'SESSION', types.SimpleNamespace(get=lambda: 'oidc', set=lambda x: None))
    r = page.c.post(f'{U}/maj/activer', json={**PREUVE, 'voie': 'services'}, headers={'X-Langue': 'fr'})
    assert r.status_code == 403 and 'compte local' in r.json()['detail'] and page.faits == []
    page.c.cookies.clear()
    assert page.c.get(f'{U}/voie', headers={'Authorization': f'Bearer {page.jeton}'}).status_code in (401, 403)


def test_interface_en_pause_refuse_les_ecritures(page, tmp_path):
    (tmp_path / 'pause-api.json').write_text(json.dumps({'fin': time.clock_gettime(time.CLOCK_BOOTTIME) + 600}))
    r = page.c.post('/api/socle/integrite')
    assert r.status_code == 503 and r.headers['Retry-After'] == '60' and r.json()['detail'] == v.REFUS
    assert page.c.get('/api/me').status_code == 200
    assert page.c.post(f'{U}/redemarrage', json={**PREUVE, 'forcer': True}).status_code == 200                   # l'issue reste ouverte
    assert page.c.post('/api/logout').status_code == 200


def test_requete_annoncee_pendant_qu_elle_dure(page, monkeypatch):
    vus = []
    monkeypatch.setattr(travaux.os, 'unlink', lambda f, vrai=os.unlink: (vus.append(os.path.basename(f)) if 'travaux/' in str(f) else None, vrai(f))[1])
    page.c.post('/api/socle/integrite')
    assert [x.split('-')[0] for x in vus] == ['requete']
    assert not [x for x in page.var.parent.rglob('travaux/*')]


# ============================================================================================== retour à l'ancienne version
def test_format_des_donnees_decide_de_la_voie(m):  # noqa: F811
    """Le retour arrière remet l'ancienne version devant des données que la nouvelle a ouvertes. Format changé : ce test échoue tant
    que la question n'a pas été tranchée. Table ou colonne ajoutée (NULL ou valeur par défaut) : l'ancienne version l'ignore, remettre
    l'empreinte à jour. Colonne retirée ou renommée, sens changé, ou champ AJOUTÉ à l'état désiré (l'ancienne version refuse un champ
    inconnu) : retirer aussi « services » de SOCLE_VOIES dans l'app.conf de cette version et le dire au CHANGELOG."""
    m.demarrer()
    m.fermer()
    c = sqlite3.connect(m.var / 'kstore.db')
    lignes = [re.sub(r'--[^\n]*', '', s) for n, s in c.execute('SELECT name, sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY name')
              if not re.search(r'_(data|idx|content|docsize|config)$', n)]
    c.close()

    def forme(d):                                            # textes d'aide et valeurs par défaut : sans effet sur la relecture
        if isinstance(d, dict):
            return {k: forme(x) for k, x in d.items() if not (k in ('title', 'description', 'default', 'examples') and not isinstance(x, dict))}
        return [forme(x) for x in d] if isinstance(d, list) else d
    lignes.append(json.dumps(forme(DesiredState.model_json_schema()), sort_keys=True))
    vu = hashlib.sha256(re.sub(r'\s+', ' ', '\n'.join(lignes)).encode()).hexdigest()
    f = json.loads((Path(__file__).parent / 'data' / 'format-base.json').read_text())
    assert f['empreinte'] == vu, f'format des données changé : {vu}'


def test_champ_inconnu_dans_l_etat_refuse():
    """Ce qui rend la règle ci-dessus nécessaire."""
    with pytest.raises(ValueError):
        DesiredState.model_validate({**DesiredState().model_dump(mode='json'), 'ajoute_apres': 1})


def test_reset_admin_puis_deux_redemarrages(m):  # noqa: F811
    """L'ancien administrateur ne revient ni au premier ni au deuxième démarrage, l'interface n'est jamais fermée au nouveau."""
    c = m.demarrer()
    assert creer_admin(m, c).status_code == 200 and entrer(c).status_code == 200
    m.fermer()
    assert cli.reset_admin() == 0
    for _ in range(2):
        c = m.demarrer()
        assert entrer(c).status_code == 401 and c.get('/').status_code == 200
    assert creer_admin(m, c, 'admin-neuf').status_code == 200
    for _ in range(2):
        c = m.demarrer()
        assert entrer(c, nom='admin-neuf').status_code == 200 and entrer(c).status_code == 401
