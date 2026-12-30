# SPDX-License-Identifier: AGPL-3.0-or-later
"""Serveurs de temps : chrony (paquet Debian) ou systemd-timesyncd (appliance à deux images)."""
import os

from kstore import heure


def ecrire(p, t):
    with open(p, 'w') as f:
        f.write(t)


def chrony(r):
    os.makedirs(r / 'usr/sbin')
    ecrire(r / 'usr/sbin/chronyd', '')


def test_ecriture_relue(tmp_path):
    s = ['ntp1.exemple.lan', '192.0.2.5']
    assert heure.lire(heure.texte(s, 'chrony')) == s and heure.lire(heure.texte(s, 'timesyncd')) == s
    assert heure.texte(s, 'timesyncd') == '[Time]\nNTP=ntp1.exemple.lan 192.0.2.5\n'
    assert heure.texte([], 'timesyncd') == '' and heure.lire(None) == []


def test_moteur_selon_la_machine(tmp_path):
    assert heure.moteur(str(tmp_path)) == 'timesyncd' and heure.fichier(str(tmp_path)).endswith('timesyncd.conf.d/kstore.conf')
    chrony(tmp_path)
    assert heure.moteur(str(tmp_path)) == 'chrony' and heure.fichier(str(tmp_path)).endswith('sources.d/kstore.sources')


def test_sauvegarde_d_une_machine_a_chrony(tmp_path):
    src = tmp_path / heure.CHRONY
    os.makedirs(src.parent)
    ecrire(src, 'server ntp1.exemple.lan iburst\nserver -x iburst\nserver 192.0.2.5 iburst\n')
    assert heure.convertir(str(tmp_path), ecrire) == ['ntp1.exemple.lan', '192.0.2.5']
    assert heure.serveurs(str(tmp_path)) == ['ntp1.exemple.lan', '192.0.2.5']
    ecrire(src, 'server autre.exemple.lan iburst\n')              # réglage présent : jamais remplacé
    assert heure.convertir(str(tmp_path), ecrire) == []


def test_sauvegarde_de_l_appliance_vers_chrony(tmp_path):
    chrony(tmp_path)
    p = tmp_path / heure.TIMESYNCD
    os.makedirs(p.parent)
    ecrire(p, '[Time]\nNTP=ntp1.exemple.lan\n')
    assert heure.convertir(str(tmp_path), ecrire) == ['ntp1.exemple.lan']
    assert (tmp_path / heure.CHRONY).read_text() == 'server ntp1.exemple.lan iburst\n'
