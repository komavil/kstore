# SPDX-License-Identifier: AGPL-3.0-or-later
"""Micrologiciels non libres Debian et microcode CPU dans l'image (2026-12-27) : matériel physique (Broadcom, QLogic,
Intel, Realtek). Section non-free-firmware dans les sources, paquets installés, contrôle de fin (paquets + licences
/usr/share/doc/<paquet>/copyright gardées) dans le socle des appliances et dans la clé USB."""
import os
import re

RACINE = os.path.join(os.path.dirname(__file__), '..', '..')
MICROLOGICIELS = ('firmware-linux-free', 'firmware-realtek', 'firmware-bnx2', 'firmware-bnx2x', 'firmware-qlogic',
                  'firmware-misc-nonfree', 'firmware-intel-misc', 'intel-microcode', 'amd64-microcode')


def test_micrologiciels_et_microcode_dans_la_cle_usb():
    with open(os.path.join(RACINE, 'packaging', 'build-usb.sh'), encoding='utf-8') as f:
        t = f.read()
    plat = t.replace('\\\n', ' ')
    assert 'C="main contrib non-free-firmware"' in t
    installe = [x for x in plat.splitlines() if x.startswith('apt-get install') and 'linux-image-amd64' in x]
    assert len(installe) == 1
    assert set(MICROLOGICIELS) <= set(installe[0].split())
    controle = [x for x in plat.splitlines() if x.startswith('chroot "$R" dpkg-query -W') and ' kstore ' in x]
    assert len(controle) == 1 and set(MICROLOGICIELS) <= set(controle[0].split())
    boucle = re.search(r'^for p in (.*); do\n  \[ -s "\$R/usr/share/doc/\$p/copyright" \]', t, re.M)
    assert boucle and set(MICROLOGICIELS) <= set(boucle.group(1).split())
    assert not re.search(r'rm -[a-zA-Z]*[rf][^\n]*usr/share/doc', t), 'licences supprimées'


def test_micrologiciels_et_microcode_dans_le_socle():
    """Appliance à deux images : noyau, micrologiciels et microcode sont dans le socle, licences contrôlées."""
    with open(os.path.join(RACINE, 'packaging', 'socle-immuable', 'construction', 'build-socle.sh'), encoding='utf-8') as f:
        t = f.read().replace('\\\n', '')
    ajout = re.search(r'^\[ "\$ARCH" != amd64 \] \|\| FW_PAQUETS="\$FW_PAQUETS ([^"]*)"', t, re.M).group(1)      # microcode : x86 seulement
    assert set(MICROLOGICIELS) <= set(re.search(r'^FW_PAQUETS="([^"]*)"', t, re.M).group(1).split() + ajout.split())
    assert re.search(r'^for p in \$FW_PAQUETS; do\n  \[ -s "\$R/usr/share/doc/\$p/copyright" \]', t, re.M)
    for f in ('GenuineIntel.bin', 'AuthenticAMD.bin'):
        assert f in t, f
