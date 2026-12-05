# Cursus
Like Rome's cursus publicus, a network of relay stations open only to those holding an imperial pass, Cursus links your servers through tunnels reserved for authorized peers.

[![CI](https://github.com/Asashi-Git/Cursus/actions/workflows/ci.yml/badge.svg)](https://github.com/Asashi-Git/Cursus/actions/workflows/ci.yml)

Cursus est un gestionnaire de serveur WireGuard écrit en Rust : un seul binaire statique,
une interface web moderne (thème sombre) protégée par mot de passe **et** double authentification (TOTP).

## Fonctionnalités

- **Interface web** : tableau de bord, création/modification/révocation des clients, QR code et
  téléchargement du `.conf`, activation/désactivation, régénération des clés, paramètres serveur.
- **2FA obligatoire** : mot de passe Argon2id + code TOTP (Aegis, Google Authenticator, …),
  protection contre le rejeu des codes, blocage après 5 échecs, sessions courtes, cookies
  `HttpOnly`/`SameSite=Strict`, protection CSRF, CSP stricte, HTTPS par défaut.
  Connexion en deux étapes (mot de passe, puis code) avec l'option « ne plus demander le
  code sur cet appareil » pendant 1, 3, 6 ou 24 h ; le mot de passe reste toujours demandé,
  et changer de mot de passe ou de 2FA révoque les appareils de confiance.
- **Plusieurs interfaces WireGuard** (wg0, wg1…) : chacune avec ses clés, son port UDP, son
  réseau VPN, ses réglages, ses règles de pare-feu et ses clients.
- **Plusieurs utilisateurs** : chaque compte a son mot de passe et sa propre 2FA, avec les mêmes
  droits que l'administrateur. Création, suppression et réinitialisation de la 2FA depuis
  l'interface, confirmées par le code 2FA de la personne qui agit.
- **Tunnel complet ou partiel** au choix pour chaque client, avec des réseaux prédéfinis.
- **Options WireGuard avancées par client** :
  - tunnel complet *sans les réseaux locaux* (le client garde son imprimante, sa box…) ;
  - restriction imposée par le pare-feu du serveur en tunnel partiel ;
  - réseaux situés derrière un client (site à site) : route et `AllowedIPs` gérés automatiquement ;
  - clé publique générée sur l'appareil (la clé privée ne passe jamais par le serveur) ;
  - IP fixe, keepalive, MTU et point d'accès propres au client, description, date d'expiration ;
  - DNS avec domaines de recherche.
- **Pare-feu** : isolation des clients entre eux, et connexions LAN → clients autorisables.
- **Options `wg-quick` du client** : port d'écoute fixe, `Table`, `FwMark`, scripts
  `PreUp`/`PostUp`/`PreDown`/`PostDown` ; côté serveur, keepalive vers un client (NAT d'un site
  distant) et `FwMark` de l'interface.
- **Tableau de bord** : connexions actives, processeur, mémoire et débit VPN en graphiques sur
  1 h, 12 h, 24 h ou 7 jours (un point toutes les 10 s, historique conservé au redémarrage).
- **IPv6 dans le tunnel (double pile)**, en option : préfixe ULA aléatoire, chaque client reçoit
  l'IPv6 qui correspond à son IPv4 (`10.0.0.5` → `fd…::5`), NAT66 vers Internet ou IPv6 routé.
  Sans IPv6, un tunnel complet bloque l'IPv6 du client pour éviter les fuites.
- **IP des clients conservée (mode routé)** : le trafic des clients traverse le serveur avec leur
  propre IP VPN (`10.0.0.x`), jamais masquée derrière l'IP du serveur. Vos règles de pare-feu
  (pfSense, …) peuvent donc cibler chaque client. Le NAT reste disponible en option.
- **Toutes les distributions Linux** : binaire statique (musl) x86_64 et aarch64, n'utilise que
  `ip`, `wg` et `iptables` ou `nftables`. Testé à chaque commit sur Debian, Ubuntu, Fedora,
  Rocky Linux, Arch, Alpine et openSUSE.

## Installation

```sh
curl -fsSL https://raw.githubusercontent.com/Asashi-Git/Cursus/main/install.sh | sudo sh
sudo cursus init          # point d'accès public, compte admin, QR code TOTP à scanner
sudo systemctl enable --now cursus     # Alpine : rc-update add cursus && rc-service cursus start
```

Puis ouvrez `http://<serveur>` : le port 80 redirige vers l'interface en HTTPS (port 443).
Le certificat est auto-signé, généré au premier démarrage (fournissez le vôtre avec
`--tls-cert`/`--tls-key`). L'ancien port 8443 reste ouvert pour les favoris existants ;
changez les ports avec `--listen` et `--redirect-http` (ou `CURSUS_LISTEN`, `CURSUS_REDIRECT_HTTP`).

Ouvrez le port UDP WireGuard (51820 par défaut) sur votre pare-feu et redirigez-le vers le serveur.

## Conserver l'IP des clients : la route statique

En mode routé (par défaut), les réponses aux clients doivent revenir vers le serveur Cursus.
Ajoutez sur votre routeur une route statique, affichée dans le tableau de bord :

```
10.0.0.0/24  via  <IP LAN du serveur Cursus>
```

Sur pfSense : *System › Routing › Gateways* (ajoutez l'IP LAN du serveur comme passerelle), puis
*System › Routing › Static Routes* (réseau `10.0.0.0/24` via cette passerelle). Le NAT sortant
automatique de pfSense couvre ce réseau pour l'accès Internet en tunnel complet.

Cursus active le forwarding IPv4 et ajoute ses propres règles, par interface (chaînes
`CURSUS-IN/FWD/NAT-wg0` en iptables, ou table `inet cursus_wg0` en nftables), sans jamais masquer les
clients, sauf si vous activez le NAT.

## Haute disponibilité (deux serveurs)

Deux serveurs Cursus partagent la même configuration et une IP virtuelle (VRRP, keepalived) :

1. Installez chaque serveur (`curl -fsSL …/install.sh | sudo sh` : keepalived est inclus, et Cursus
   installe lui-même ce qui manque sur un serveur existant), puis `sudo cursus init`.
2. Page **Haute disponibilité** du premier serveur : « Activer en primaire » avec l'adresse du
   second (`https://IP`) et une IP libre du LAN comme IP virtuelle. Copiez le secret affiché.
3. Sur le second : « Rejoindre en secondaire » avec ce secret. Il reçoit les interfaces (mêmes
   clés), les clients et les utilisateurs, et passe en lecture seule.
4. Sur le routeur : redirigez le port UDP WireGuard vers l'IP virtuelle et, en mode routé, faites
   passer la route statique du réseau VPN par cette même IP.

Le primaire pousse son état à chaque modification et toutes les 30 s, chiffré et authentifié
(ChaCha20-Poly1305, clé dérivée du secret partagé, anti-rejeu). keepalived bascule l'IP virtuelle en
quelques secondes si le primaire tombe ou perd une interface WireGuard. Si le primaire est perdu,
« Promouvoir en primaire » sur le secondaire : l'ancien primaire ne peut plus écraser la configuration
tant qu'il n'est pas repassé en secondaire. Les deux serveurs doivent se joindre en HTTPS, échanger le
protocole VRRP (IP 112) et avoir l'heure synchronisée (NTP).

## Ligne de commande

| Commande | Rôle |
|---|---|
| `cursus init` | Crée les clés serveur, les paramètres et le compte admin (mot de passe + TOTP) |
| `cursus serve` | Configure le réseau et lance l'interface web |
| `cursus apply [--dry-run]` | Applique la configuration réseau (ou affiche les commandes) |
| `cursus down` | Supprime l'interface et les règles Cursus |
| `cursus doctor` | Vérifie que la machine peut faire tourner Cursus |
| `cursus peer list/add/show/remove` | Gère les clients sans l'interface web |
| `cursus user list/add/remove` | Gère les comptes de l'interface web |
| `cursus interface list/add/remove` | Gère les interfaces WireGuard (wg0, wg1…) |
| `cursus cluster status/check` | État de la haute disponibilité ; `check` sert de test de santé à keepalived |
| `cursus reset-admin [--username X]` | Nouveau mot de passe et nouveau secret TOTP (téléphone perdu) |

L'état (paramètres, clients, clés) est stocké dans `/var/lib/cursus/state.json` (mode 600).

## Développement

```sh
cargo test                                    # tests unitaires
cargo run -- --state ./dev/state.json init --endpoint vpn.example.org
cargo run -- --state ./dev/state.json serve --no-apply --insecure-http --listen 127.0.0.1:8080
```

`--no-apply` lance l'interface sans toucher au réseau (démo, développement de l'interface).

La CI GitHub Actions vérifie à chaque push : formatage, clippy, tests unitaires, build statique
x86_64/aarch64, un test de bout en bout avec un vrai tunnel WireGuard (namespaces réseau : on
vérifie que la machine du LAN voit l'IP VPN du client, puis l'IP du serveur en mode NAT, et que la
révocation coupe l'accès), et l'installation sur 7 distributions. Un tag `v*` publie une release.
