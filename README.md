# TP de synthèse SMARTTECH (domaine glsi.lan)

Infrastructure d'une PME : DHCP, DNS, SSH, partage de fichiers SMB/Samba.

## Plan d'adressage (réseau hôte uniquement 192.168.56.0/24)

| Machine | Rôle | Adresse |
|---|---|---|
| PC-WIN | Windows 11, partage Direction | 192.168.56.1 |
| srv | Kea, BIND, SSH, Samba | 192.168.56.10 |
| cli-linux | Client (réservation Kea) | 192.168.56.50 |

srv possède une deuxième carte en pont pour Internet. Kea n'écoute jamais sur cette carte.

## Contenu du dépôt

- `conf/kea/` : kea-dhcp4.conf (réservation .50, DNS et domaine distribués)
- `conf/bind/` : options, zones directe et inverse, alias fichiers et bureau
- `conf/ssh/` : connexion par clé uniquement
- `conf/samba/` : smb.conf (SMB3 minimum, signature obligatoire, pas d'invité, chiffrement sur direction)
- `spec/matrice-droits.yaml` : qui accède à quoi (rw ou none)
- `scripts/apply-matrice.py` : crée groupes, utilisateurs, comptes Samba et dossiers (relançable)
- `scripts/windows/` : Setup-Direction.ps1 et Reset-Direction.ps1

## Utilisation

Sur srv : `sudo python3 scripts/apply-matrice.py`
Sur PC-WIN (PowerShell administrateur) : `.\scripts\windows\Setup-Direction.ps1`
Fin de TP : `.\scripts\windows\Reset-Direction.ps1`

## Sécurité

Aucun mot de passe dans le dépôt. Les identifiants sont demandés au clavier et rangés
hors dépôt (`/etc/smarttech/creds` sur srv, `/etc/smb-direction.cred` sur cli-linux), en chmod 600.
