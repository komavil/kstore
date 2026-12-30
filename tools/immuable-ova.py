#!/usr/bin/env python3
"""OVA de kstore système immuable (1.8.0) : VM EFI à deux disques — disque système (ESP, emplacements A/B,
configuration : <app>-<v>-systeme.img) et disque de données (<app>-<v>-donnees.img, ext4 KSTORE-DATA : état de
l'appli) — avec les propriétés OVF de kstore (packaging/socle/ovf-produit.xml, transport guestinfo d'open-vm-tools).

Usage : tools/immuable-ova.py --systeme <systeme.img> --donnees <donnees.img> --version 1.9.5 --sortie <kstore-<v>.ova>
        [--ram-mo 8192] [--cpu 4]
Paquet hôte : qemu-utils (qemu-img). Disques des pools : ajoutés ensuite à la VM (page Disques de kstore).
Disques en contrôleur SCSI (emplacement PCI 32), carte vmxnet3 (emplacement PCI 33 : même nom d'interface que les
OVA 1.7.x, ens33), Secure Boot désactivé (image non signée pour l'UEFI :
voir docs/socle-os-immuable.md du workspace, « Secure Boot »).
"""
from __future__ import annotations

import argparse
import hashlib
import os
import subprocess
import tarfile
import tempfile
from pathlib import Path

ICI = Path(__file__).resolve().parent
PRODUIT = ICI.parent / 'packaging' / 'socle' / 'ovf-produit.xml'

OVF = """<?xml version="1.0" encoding="UTF-8"?>
<Envelope xml:lang="fr-FR" xmlns="http://schemas.dmtf.org/ovf/envelope/1" xmlns:ovf="http://schemas.dmtf.org/ovf/envelope/1"
 xmlns:rasd="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_ResourceAllocationSettingData"
 xmlns:vssd="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_VirtualSystemSettingData"
 xmlns:vmw="http://www.vmware.com/schema/ovf" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <References>
    <File ovf:id="systeme" ovf:href="{vmdk1}" ovf:size="{t1}"/>
    <File ovf:id="donnees" ovf:href="{vmdk2}" ovf:size="{t2}"/>
  </References>
  <DiskSection><Info>Virtual disk information</Info>
    <Disk ovf:diskId="systeme" ovf:fileRef="systeme" ovf:capacity="{c1}" ovf:capacityAllocationUnits="byte"
     ovf:format="http://www.vmware.com/interfaces/specifications/vmdk.html#streamOptimized"/>
    <Disk ovf:diskId="donnees" ovf:fileRef="donnees" ovf:capacity="{c2}" ovf:capacityAllocationUnits="byte"
     ovf:format="http://www.vmware.com/interfaces/specifications/vmdk.html#streamOptimized"/>
  </DiskSection>
  <NetworkSection><Info>The list of logical networks</Info>
    <Network ovf:name="VM Network"><Description>The VM Network network</Description></Network></NetworkSection>
  <VirtualSystem ovf:id="kstore-{v}">
    <Info>A virtual machine</Info>
    <Name>kstore-{v}</Name>
    <OperatingSystemSection ovf:id="96" vmw:osType="debian12_64Guest"><Info>The kind of installed guest operating system</Info>
      <Description>Debian GNU/Linux 13 (64-bit)</Description></OperatingSystemSection>
    <VirtualHardwareSection ovf:transport="com.vmware.guestInfo"><Info>Virtual hardware requirements</Info>
      <System><vssd:ElementName>Virtual Hardware Family</vssd:ElementName><vssd:InstanceID>0</vssd:InstanceID>
        <vssd:VirtualSystemIdentifier>kstore-{v}</vssd:VirtualSystemIdentifier><vssd:VirtualSystemType>vmx-14</vssd:VirtualSystemType></System>
      <Item><rasd:AllocationUnits>hertz * 10^6</rasd:AllocationUnits><rasd:ElementName>{cpu} virtual CPU(s)</rasd:ElementName>
        <rasd:InstanceID>1</rasd:InstanceID><rasd:ResourceType>3</rasd:ResourceType><rasd:VirtualQuantity>{cpu}</rasd:VirtualQuantity></Item>
      <Item><rasd:AllocationUnits>byte * 2^20</rasd:AllocationUnits><rasd:ElementName>{ram}MB of memory</rasd:ElementName>
        <rasd:InstanceID>2</rasd:InstanceID><rasd:ResourceType>4</rasd:ResourceType><rasd:VirtualQuantity>{ram}</rasd:VirtualQuantity></Item>
      <Item><rasd:Address>0</rasd:Address><rasd:ElementName>SCSI controller 0</rasd:ElementName><rasd:InstanceID>3</rasd:InstanceID>
        <rasd:ResourceSubType>VirtualSCSI</rasd:ResourceSubType><rasd:ResourceType>6</rasd:ResourceType>
        <vmw:Config ovf:required="false" vmw:key="slotInfo.pciSlotNumber" vmw:value="32"/></Item>
      <Item><rasd:AddressOnParent>0</rasd:AddressOnParent><rasd:ElementName>Hard disk 1</rasd:ElementName>
        <rasd:HostResource>ovf:/disk/systeme</rasd:HostResource><rasd:InstanceID>4</rasd:InstanceID><rasd:Parent>3</rasd:Parent>
        <rasd:ResourceType>17</rasd:ResourceType></Item>
      <Item><rasd:AddressOnParent>1</rasd:AddressOnParent><rasd:ElementName>Hard disk 2</rasd:ElementName>
        <rasd:HostResource>ovf:/disk/donnees</rasd:HostResource><rasd:InstanceID>5</rasd:InstanceID><rasd:Parent>3</rasd:Parent>
        <rasd:ResourceType>17</rasd:ResourceType></Item>
      <Item><rasd:AutomaticAllocation>true</rasd:AutomaticAllocation><rasd:Connection>VM Network</rasd:Connection>
        <rasd:ElementName>Network adapter 1</rasd:ElementName><rasd:InstanceID>6</rasd:InstanceID>
        <rasd:ResourceSubType>VmxNet3</rasd:ResourceSubType><rasd:ResourceType>10</rasd:ResourceType>
        <vmw:Config ovf:required="false" vmw:key="slotInfo.pciSlotNumber" vmw:value="33"/></Item>
      <vmw:Config ovf:required="false" vmw:key="firmware" vmw:value="efi"/>
      <vmw:Config ovf:required="false" vmw:key="bootOptions.efiSecureBootEnabled" vmw:value="false"/>
      <vmw:Config ovf:required="false" vmw:key="tools.syncTimeWithHost" vmw:value="false"/>
      <vmw:ExtraConfig ovf:required="false" vmw:key="disk.EnableUUID" vmw:value="TRUE"/>
    </VirtualHardwareSection>
    <AnnotationSection ovf:required="false"><Info>A human-readable annotation</Info>
      <Annotation>kstore {v} — storage OS (Debian 13), immutable system (dm-verity, A/B), https://github.com/komavil/kstore</Annotation>
    </AnnotationSection>
{produit}
  </VirtualSystem>
{strings}
</Envelope>
"""


def anonyme(ti: tarfile.TarInfo) -> tarfile.TarInfo:
    ti.uid = ti.gid = 0
    ti.uname = ti.gname = ''
    return ti


def vmdk(img: str, dst: str):
    subprocess.run(['qemu-img', 'convert', '-f', 'raw', '-O', 'vmdk', '-o', 'subformat=streamOptimized', img, dst],
                   check=True)


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--systeme', required=True)
    p.add_argument('--donnees', required=True)
    p.add_argument('--version', required=True)
    p.add_argument('--sortie', required=True)
    p.add_argument('--ram-mo', type=int, default=8192)
    p.add_argument('--cpu', type=int, default=4)
    a = p.parse_args()
    x = PRODUIT.read_text(encoding='utf-8')
    produit = x[x.index('<ProductSection>'):x.index('</ProductSection>') + len('</ProductSection>')]
    strings = x[x.index('<Strings'):x.index('</Strings>') + len('</Strings>')]
    v = a.version
    nom = f'kstore-{v}'
    with tempfile.TemporaryDirectory(dir=os.path.dirname(os.path.abspath(a.sortie))) as t:
        d1, d2 = os.path.join(t, f'{nom}-disk-0.vmdk'), os.path.join(t, f'{nom}-disk-1.vmdk')
        vmdk(a.systeme, d1)
        vmdk(a.donnees, d2)
        ovf = OVF.format(vmdk1=os.path.basename(d1), vmdk2=os.path.basename(d2), t1=os.path.getsize(d1),
                         t2=os.path.getsize(d2), c1=os.path.getsize(a.systeme), c2=os.path.getsize(a.donnees), v=v,
                         cpu=a.cpu, ram=a.ram_mo, produit='    ' + produit, strings='  ' + strings)
        ovf_p = os.path.join(t, f'{nom}.ovf')
        open(ovf_p, 'w', encoding='utf-8').write(ovf)
        mf = os.path.join(t, f'{nom}.mf')
        with open(mf, 'w') as m:
            for f in (ovf_p, d1, d2):
                h = hashlib.sha256()
                with open(f, 'rb') as fh:
                    for b in iter(lambda: fh.read(1 << 22), b''):
                        h.update(b)
                m.write(f'SHA256({os.path.basename(f)})= {h.hexdigest()}\n')
        with tarfile.open(a.sortie + '.part', 'w', format=tarfile.USTAR_FORMAT) as tar:
            for f in (ovf_p, mf, d1, d2):
                tar.add(f, arcname=os.path.basename(f), filter=anonyme)
        os.replace(a.sortie + '.part', a.sortie)
    print(f'{a.sortie} ({os.path.getsize(a.sortie) // 2**20} Mio)')


if __name__ == '__main__':
    main()
