#!/usr/bin/env python3
"""Serveur SMTP de test (lot B, alertes par e-mail) : reçoit les messages de kstore sans rien envoyer ailleurs.

Bibliothèque standard seulement (smtpd a été retiré de Python 3.12). Prend en charge EHLO, STARTTLS, TLS implicite,
AUTH PLAIN / LOGIN (compte et mot de passe donnés) et AUTH XOAUTH2 (jeton donné ; réponse d'erreur au format Google /
Microsoft : 334 + JSON puis 535), MAIL / RCPT / DATA / RSET / NOOP / QUIT. Chaque message est écrit en .eml dans le
dossier de sortie et résumé sur la sortie standard (une ligne JSON).

Usage : tools/smtp-test.py --dir <dossier> [--port 2525] [--tls-port 2465] [--user u --password p] [--token t]
        [--require-auth]
Le certificat autosigné (CN = nom de la machine) est créé dans <dossier>/cert.pem au premier lancement (openssl).
"""
from __future__ import annotations

import argparse
import base64
import email
import email.policy
import json
import os
import socket
import socketserver
import ssl
import subprocess
import threading
import time

A = None
CTX = None


def certificat(dossier: str):
    cert, cle = os.path.join(dossier, 'cert.pem'), os.path.join(dossier, 'key.pem')
    if not os.path.exists(cert):
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '30', '-subj',
                        f'/CN={socket.gethostname()}', '-keyout', cle, '-out', cert], check=True, capture_output=True)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, cle)
    return ctx


class Session(socketserver.StreamRequestHandler):
    implicite = False

    def envoie(self, ligne: str):
        self.wfile.write((ligne + '\r\n').encode())
        self.wfile.flush()

    def ligne(self) -> str | None:
        b = self.rfile.readline(65536)
        return None if not b else b.decode(errors='replace').rstrip('\r\n')

    def basculer_tls(self):
        self.connection = self.request = CTX.wrap_socket(self.request, server_side=True)
        self.rfile = self.connection.makefile('rb')
        self.wfile = self.connection.makefile('wb')
        self.tls = self.connection.version()

    def handle(self):
        self.tls = None
        self.auth = None
        if self.implicite:
            try:
                self.basculer_tls()
            except ssl.SSLError as e:
                print(json.dumps({'event': 'tls_error', 'peer': self.client_address[0], 'error': str(e)}), flush=True)
                return
        self.envoie(f'220 {socket.gethostname()} ESMTP smtp-test kstore')
        mail, rcpt = None, []
        while True:
            l = self.ligne()
            if l is None:
                return
            cmd = l.split(' ', 1)[0].upper()
            arg = l[len(cmd):].strip()
            if cmd in ('EHLO', 'HELO'):
                ext = ['SIZE 10485760', '8BITMIME', 'SMTPUTF8']
                if not self.tls and not self.implicite:
                    ext.append('STARTTLS')
                if self.tls:
                    ext.append('AUTH PLAIN LOGIN XOAUTH2')
                self.envoie(f'250-{socket.gethostname()} bonjour {arg}')
                for i, e in enumerate(ext):
                    self.envoie(('250 ' if i == len(ext) - 1 else '250-') + e)
            elif cmd == 'STARTTLS' and not self.tls:
                self.envoie('220 2.0.0 prêt pour TLS')
                try:
                    self.basculer_tls()
                except (ssl.SSLError, OSError) as e:
                    print(json.dumps({'event': 'tls_error', 'peer': self.client_address[0], 'error': str(e)}), flush=True)
                    return
            elif cmd == 'AUTH':
                if not self.tls:
                    self.envoie('538 5.7.11 chiffrement requis')
                    continue
                self.authentifier(arg)
            elif cmd == 'MAIL':
                if A.require_auth and not self.auth:
                    self.envoie('530 5.7.0 authentification requise')
                    continue
                mail, rcpt = arg[5:].strip(), []
                self.envoie('250 2.1.0 ok')
            elif cmd == 'RCPT':
                rcpt.append(arg[3:].strip())
                self.envoie('250 2.1.5 ok')
            elif cmd == 'DATA':
                self.envoie('354 fin par <CRLF>.<CRLF>')
                lignes = []
                while True:
                    x = self.rfile.readline(1 << 20)
                    if not x or x in (b'.\r\n', b'.\n'):
                        break
                    lignes.append(x[1:] if x.startswith(b'..') else x)
                brut = b''.join(lignes)
                nom = os.path.join(A.dir, f'{time.strftime("%Y%m%d-%H%M%S")}-{int(time.time() * 1000) % 1000:03d}.eml')
                with open(nom, 'wb') as f:
                    f.write(brut)
                sujet = str(email.message_from_bytes(brut, policy=email.policy.default).get('subject', ''))
                print(json.dumps({'event': 'message', 'peer': self.client_address[0], 'tls': self.tls, 'auth': self.auth,
                                  'from': mail, 'to': rcpt, 'subject': sujet, 'bytes': len(brut), 'file': nom},
                                 ensure_ascii=False), flush=True)
                self.envoie('250 2.0.0 reçu')
            elif cmd == 'RSET':
                mail, rcpt = None, []
                self.envoie('250 ok')
            elif cmd == 'NOOP':
                self.envoie('250 ok')
            elif cmd == 'QUIT':
                self.envoie('221 au revoir')
                return
            else:
                self.envoie('502 5.5.2 commande inconnue')

    def authentifier(self, arg: str):
        meca, _, init = arg.partition(' ')
        meca = meca.upper()
        if meca == 'PLAIN':
            if not init:
                self.envoie('334 ')
                init = self.ligne() or ''
            try:
                _, u, p = base64.b64decode(init).decode().split('\x00')
            except Exception:
                self.envoie('501 5.5.2 PLAIN mal formé')
                return
            self.verifier('PLAIN', u, p)
        elif meca == 'LOGIN':
            self.envoie('334 ' + base64.b64encode(b'Username:').decode())
            u = base64.b64decode(self.ligne() or '').decode()
            self.envoie('334 ' + base64.b64encode(b'Password:').decode())
            p = base64.b64decode(self.ligne() or '').decode()
            self.verifier('LOGIN', u, p)
        elif meca == 'XOAUTH2':
            if not init:
                self.envoie('334 ')
                init = self.ligne() or ''
            try:
                champs = dict(x.split('=', 1) for x in base64.b64decode(init).decode().split('\x01') if '=' in x)
                user, tok = champs.get('user'), champs.get('auth', '').removeprefix('Bearer ')
            except Exception:
                user, tok = None, None
            if A.token and tok == A.token and user:
                self.auth = f'XOAUTH2 {user}'
                print(json.dumps({'event': 'auth', 'mech': 'XOAUTH2', 'user': user, 'ok': True}), flush=True)
                self.envoie('235 2.7.0 authentification réussie')
            else:
                print(json.dumps({'event': 'auth', 'mech': 'XOAUTH2', 'user': user, 'ok': False}), flush=True)
                self.envoie('334 ' + base64.b64encode(b'{"status":"401","schemes":"bearer","scope":"SMTP.Send"}').decode())
                self.ligne()
                self.envoie('535 5.7.3 authentification refusée')
        else:
            self.envoie('504 5.5.4 mécanisme non pris en charge')

    def verifier(self, meca, u, p):
        ok = A.user is not None and u == A.user and p == A.password
        print(json.dumps({'event': 'auth', 'mech': meca, 'user': u, 'ok': ok}), flush=True)
        if ok:
            self.auth = f'{meca} {u}'
            self.envoie('235 2.7.0 authentification réussie')
        else:
            self.envoie('535 5.7.8 identifiants refusés')


class Implicite(Session):
    implicite = True


class Serveur(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main():
    global A, CTX
    p = argparse.ArgumentParser()
    p.add_argument('--dir', required=True)
    p.add_argument('--bind', default='0.0.0.0')
    p.add_argument('--port', type=int, default=2525)
    p.add_argument('--tls-port', type=int, default=0)
    p.add_argument('--user')
    p.add_argument('--password')
    p.add_argument('--token')
    p.add_argument('--require-auth', action='store_true')
    A = p.parse_args()
    os.makedirs(A.dir, exist_ok=True)
    CTX = certificat(A.dir)
    serveurs = [Serveur((A.bind, A.port), Session)]
    if A.tls_port:
        serveurs.append(Serveur((A.bind, A.tls_port), Implicite))
    for s in serveurs[1:]:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    print(json.dumps({'event': 'ready', 'port': A.port, 'tls_port': A.tls_port, 'dir': A.dir}), flush=True)
    serveurs[0].serve_forever()


if __name__ == '__main__':
    main()
