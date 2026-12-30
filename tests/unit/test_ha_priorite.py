"""1.9.3 : une transition HA (ha.promote…) n'attend jamais une tâche de fond (bug relevé lors d'une mise à jour de cluster en 1.9.2 :
promotion bloquée 27,6 s derrière « updates.refresh », la vérification planifiée des mises à jour, qui tenait MUT)."""
import os
import threading
import time

import pytest

from kstore.agent import priorite, server, shares
from kstore.agent.plan import PlanError


def _lancer_bloquee(op):
    """Lance op (tâche de fond simulée) dans un fil ; elle ne rend la main qu'à la libération de l'événement."""
    entree, sortie = threading.Event(), threading.Event()

    def fn(a):
        entree.set()
        sortie.wait(10)
        return 'fini'
    t = threading.Thread(target=server.executer, args=(op, True, fn, {}), daemon=True)
    t.start()
    assert entree.wait(5)
    return t, sortie


@pytest.fixture
def passif(monkeypatch):
    """Nœud passif d'un cluster actif / passif : celui qui sera promu."""
    from kstore.agent import ha
    monkeypatch.setattr(ha, 'enabled', lambda: True)
    monkeypatch.setattr(ha, 'multi', lambda *a: False)
    monkeypatch.setattr(ha, 'role', lambda: 'passive')


@pytest.mark.parametrize('op', sorted(server.FOND - server.FOND_STOCKAGE))
def test_promotion_jamais_derriere_une_tache_de_fond(op, passif):
    t, sortie = _lancer_bloquee(op)
    try:
        t0 = time.monotonic()
        assert server.executer('ha.promote', True, lambda a: 'actif', {}) == 'actif'
        assert time.monotonic() - t0 < 0.5
        assert not server.MUT.locked()
    finally:
        sortie.set()
        t.join(5)


def test_verification_planifiee_hors_mut():
    """Cas exact du banc : updates.refresh en cours, MUT reste libre."""
    t, sortie = _lancer_bloquee('updates.refresh')
    try:
        assert not server.MUT.locked()
        assert server.MUT.acquire(timeout=0.2)
        server.MUT.release()
    finally:
        sortie.set()
        t.join(5)


def test_operations_reelles_classees():
    for op in server.FOND | server.TRANSITION_HA:
        assert op in server.OPS, op
    assert 'updates.refresh' in server.FOND and 'ha.promote' in server.TRANSITION_HA
    assert not server.FOND & server.TRANSITION_HA
    assert server.FOND_STOCKAGE <= server.FOND


def test_tache_stockage_reportee_pendant_une_bascule():
    priorite.debut()
    try:
        with pytest.raises(PlanError, match='reportée'):
            server.executer('snapshot.run', True, lambda a: 'x', {})
        # apt : rien à voir avec le stockage, pas reporté
        assert server.executer('updates.refresh', True, lambda a: 'ok', {}) == 'ok'
    finally:
        priorite.fin()
    assert not priorite.transition_ha()


def test_transition_signalee_avant_mut():
    """La promotion se signale dès son arrivée, même si un réglage utilisateur tient MUT."""
    vu = threading.Event()
    with server.MUT:
        t = threading.Thread(target=server.executer, args=('ha.promote', True, lambda a: None, {}), daemon=True)
        t.start()
        for _ in range(100):
            if priorite.transition_ha():
                vu.set()
                break
            threading.Event().wait(0.01)
    t.join(5)
    assert vu.is_set()
    assert not priorite.transition_ha()


def test_meme_tache_de_fond_pas_deux_fois():
    t, sortie = _lancer_bloquee('snapshot.run')
    try:
        with pytest.raises(PlanError, match='déjà en cours'):
            server.executer('snapshot.run', True, lambda a: 'x', {})
    finally:
        sortie.set()
        t.join(5)


def test_purge_corbeille_interrompue(tmp_path, monkeypatch):
    from types import SimpleNamespace
    racine = tmp_path / 'p' / shares.RECYCLE_DIR
    racine.mkdir(parents=True)
    f = racine / 'vieux'
    f.write_text('x')
    os.utime(f, (1, 1))
    st = SimpleNamespace(smb_shares=[SimpleNamespace(name='p', recycle=True, recycle_days=1)])
    monkeypatch.setattr(shares, 'share_path', lambda state, s: str(tmp_path / 'p'))
    monkeypatch.setattr(shares, 'log', lambda m: None)
    r = shares.recycle_purge(st, arret=lambda: True)
    assert r['p']['interrompu'] and f.exists()
    r = shares.recycle_purge(st, arret=lambda: False)
    assert r['p']['fichiers'] == 1 and not f.exists()


@pytest.mark.parametrize('op', sorted(server.FOND_STOCKAGE))
def test_tache_stockage_ignoree_sur_le_passif(op, passif):
    """Le nœud qui sera promu ne tient jamais MUT pour une tâche de stockage : la promotion passe tout de suite."""
    appel = []
    assert server.executer(op, True, lambda a: appel.append(1), {}) == {'passif': True, 'ignore': op}
    assert not appel and not server.MUT.locked()


def test_stockage_reporte_si_mut_pris():
    """Revue 1.9.3 (S2-1) : un snapshot ne se mêle jamais à une rétrogradation ou à une application en cours."""
    with server.MUT:
        with pytest.raises(PlanError, match='reportée'):
            server.executer('snapshot.run', True, lambda a: 'x', {})


def test_retrogradation_apres_le_snapshot_en_cours():
    """Nœud actif : une rétrogradation arrivée pendant un snapshot attend sa fin (quelques secondes) au lieu de faire
    vgchange -an pendant lvcreate -s ; le snapshot, lui, tenait MUT."""
    t, sortie = _lancer_bloquee('snapshot.run')
    try:
        assert server.MUT.locked()
        fin = []
        r = threading.Thread(target=lambda: fin.append(server.executer('ha.demote', True, lambda a: 'passif', {})),
                             daemon=True)
        r.start()
        r.join(0.3)
        assert not fin                      # attend le snapshot
    finally:
        sortie.set()
        t.join(5)
    r.join(5)
    assert fin == ['passif']


def test_tache_reportee_relancee_apres_la_bascule(monkeypatch):
    """Contre-revue 1.9.3, S2-6 : un snapshot planifié reporté par une bascule était perdu jusqu'au passage suivant
    de sa minuterie ; il est maintenant relancé dès la fin de la transition HA, une seule fois."""
    monkeypatch.setattr(server, 'RELANCE_DELAI', 0.05)
    server._reportees.clear()
    faits = []
    fini = threading.Event()

    def snap(a):
        faits.append(a.get('policy'))
        fini.set()
        return 'ok'
    priorite.debut()
    try:
        for _ in range(3):                  # même tâche reportée trois fois : gardée une seule fois
            with pytest.raises(PlanError, match='reportée'):
                server.executer('snapshot.run', True, snap, {'policy': 'p1'})
        assert len(server._reportees) == 1 and not faits
    finally:
        priorite.fin()
    server._planifier_relance()
    assert fini.wait(5)
    time.sleep(0.2)
    assert faits == ['p1'] and not server._reportees


def test_tache_reportee_relancee_apres_mut(monkeypatch):
    monkeypatch.setattr(server, 'RELANCE_DELAI', 0.05)
    server._reportees.clear()
    fini = threading.Event()
    with server.MUT:
        with pytest.raises(PlanError, match='reportée'):
            server.executer('job.run', True, lambda a: fini.set(), {'id': 'j'})
    server.executer('net.apply_test', True, lambda a: None, {})     # opération qui tenait MUT terminée
    assert fini.wait(5)
