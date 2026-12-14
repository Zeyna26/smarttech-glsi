#!/usr/bin/env python3
import getpass, os, socket, subprocess, sys, tempfile
import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
SPEC = os.path.join(HERE, "..", "spec", "matrice-droits.yaml")
CREDS = os.environ.get("SMARTTECH_CREDS", os.path.expanduser("~/.smarttech-creds"))
spec = yaml.safe_load(open(SPEC))
DOM, SRV = spec["domaine"], spec["serveur"]
SSH_USER = os.environ.get("SSH_USER", os.environ.get("USER", "root"))
ENC = "--client-protection=encrypt"
results = []


def sh(cmd):
    r = subprocess.run(cmd, text=True, capture_output=True, timeout=40)
    return r.returncode, r.stdout + r.stderr


def check(nom, ok, detail=""):
    results.append((nom, ok))
    d = detail.strip().replace("\n", " ")[:150]
    print(f"[{'PASS' if ok else 'FAIL'}] {nom}" + (f"  -> {d}" if (d and not ok) else ""))


def load_creds():
    d = {}
    if os.path.exists(CREDS):
        for l in open(CREDS):
            if "=" in l and not l.startswith("#"):
                u, p = l.strip().split("=", 1)
                d[u] = p
    return d


C = load_creds()


def pw(user):
    if user not in C:
        C[user] = getpass.getpass(f"Mot de passe Samba de {user} : ")
    return C[user]


def smb(user, share, cmd, extra=()):
    rc, out = sh(["smbclient", f"//{SRV}/{share}", "-U", f"{user}%{pw(user)}",
                  "-m", "SMB3", *extra, "-c", cmd])
    return rc == 0 and "NT_STATUS" not in out, out


# 1. DHCP
rc, out = sh(["ip", "-4", "-o", "addr", "show"])
check("DHCP : adresse 192.168.56.50 recue", spec["hotes"]["cli-linux"] in out, out)
rc, out = sh(["resolvectl", "status"])
check("DHCP : DNS 192.168.56.10 recu", spec["hotes"]["srv"] in out, out)
check("DHCP : domaine glsi.lan recu", DOM in out, out)

# 2. DNS direct, alias, inverse
for h, ip in spec["hotes"].items():
    rc, out = sh(["dig", "+short", f"{h}.{DOM}"])
    check(f"DNS : {h}.{DOM} -> {ip}", ip in out.split(), out)
    rc, out = sh(["dig", "+short", "-x", ip])
    check(f"DNS inverse : {ip} -> {h}.{DOM}.", f"{h}.{DOM}." in out, out)
for a, cible in spec["alias"].items():
    rc, out = sh(["dig", "+short", f"{a}.{DOM}"])
    check(f"DNS : alias {a}.{DOM} -> {cible}", spec["hotes"][cible] in out, out)

# 3. SSH par cle uniquement
opts = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-o", "StrictHostKeyChecking=accept-new"]
rc, out = sh(["ssh", *opts, f"{SSH_USER}@{SRV}", "true"])
check("SSH : connexion par cle", rc == 0, out)
rc, out = sh(["ssh", *opts, "-o", "PubkeyAuthentication=no",
              "-o", "PreferredAuthentications=password", f"{SSH_USER}@{SRV}", "true"])
check("SSH : mot de passe refuse", rc != 0, out)

# 4. Ports ouverts
for h, ports in spec["ports"].items():
    for p in ports:
        try:
            socket.create_connection((f"{h}.{DOM}", p), timeout=3).close()
            ok = True
        except OSError:
            ok = False
        check(f"Port : {h}.{DOM}:{p} ouvert", ok)

# 5. Matrice des droits (generee depuis le YAML)
tmp = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False)
tmp.write("test\n")
tmp.close()
for user, partages in spec["droits"].items():
    for share, perm in partages.items():
        enc = [ENC] if spec["partages"][share]["chiffre"] else []
        f = f"t_{user}.txt"
        if perm == "rw":
            ok, o = smb(user, share, f"put {tmp.name} {f}; del {f}", enc)
            check(f"Droits : {user} lit et ecrit sur {share}", ok, o)
        elif perm == "r":
            ok1, o1 = smb(user, share, "ls", enc)
            ok2, _ = smb(user, share, f"put {tmp.name} {f}", enc)
            check(f"Droits : {user} lecture seule sur {share}", ok1 and not ok2, o1)
        else:
            ok, o = smb(user, share, "ls", enc)
            check(f"Droits : {user} refuse sur {share}", (not ok) and "ACCESS_DENIED" in o, o)
for u in spec["utilisateurs"]:
    n = u["nom"]
    ok, o = smb(n, n, f"put {tmp.name} h_{n}.txt; del h_{n}.txt")
    check(f"Droits : {n} lit et ecrit dans son home", ok, o)
os.unlink(tmp.name)

# 6. Invite refuse
for share in spec["partages"]:
    rc, out = sh(["smbclient", f"//{SRV}/{share}", "-N", "-m", "SMB3", "-c", "ls"])
    check(f"Invite : acces anonyme refuse sur {share}", rc != 0 or "NT_STATUS" in out, out)

# 7. SMB3 minimum et chiffrement
u = next(iter(spec["droits"]))
rc, out = sh(["smbclient", f"//{SRV}/projets", "-U", f"{u}%{pw(u)}", "-m", "SMB2_10", "-c", "ls"])
check("SMB3 minimum : SMB2 refuse", rc != 0 or "NT_STATUS" in out, out)
for share, p in spec["partages"].items():
    if p["chiffre"]:
        du = next((x for x, d in spec["droits"].items() if d.get(share) == "rw"), None)
        ok, o = smb(du, share, "ls", [ENC])
        check(f"Chiffrement : acces chiffre OK sur {share}", ok, o)
        rc, o = sh(["ssh", *opts, f"{SSH_USER}@{SRV}", "testparm -s 2>/dev/null"])
        bloc = o.split(f"[{share}]")[-1].split("\n[")[0]
        check(f"Chiffrement : smb encrypt = required sur {share}", "smb encrypt = required" in bloc, o)

ko = [n for n, ok in results if not ok]
print(f"\n{len(results) - len(ko)}/{len(results)} tests reussis")
with open(os.path.join(HERE, "rapport-tests.md"), "w") as f:
    f.write("| Test | Resultat |\n|---|---|\n")
    for n, ok in results:
        f.write(f"| {n} | {'PASS' if ok else 'FAIL'} |\n")
sys.exit(1 if ko else 0)
