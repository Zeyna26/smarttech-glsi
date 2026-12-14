#!/usr/bin/env python3
import getpass, os, subprocess, sys
import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
SPEC = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "..", "spec", "matrice-droits.yaml")
CREDS = os.environ.get("SMARTTECH_CREDS", "/etc/smarttech/creds")
SHARES_D = "/etc/samba/shares.d"


def run(cmd, **kw):
    return subprocess.run(cmd, text=True, capture_output=True, **kw)


def load_creds():
    d = {}
    if os.path.exists(CREDS):
        for line in open(CREDS):
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                u, p = line.split("=", 1)
                d[u] = p
    return d


def save_cred(user, pw):
    os.makedirs(os.path.dirname(CREDS), exist_ok=True)
    with open(CREDS, "a") as f:
        f.write(f"{user}={pw}\n")
    os.chmod(CREDS, 0o600)


def main():
    if os.geteuid() != 0:
        sys.exit("Lance ce script avec sudo.")
    spec = yaml.safe_load(open(SPEC))
    creds = load_creds()

    for g in spec["groupes"]:
        if run(["getent", "group", g]).returncode != 0:
            run(["groupadd", g], check=True)
            print(f"[+] groupe {g}")

    samba_users = {l.split(":")[0] for l in run(["pdbedit", "-L"]).stdout.splitlines() if l}
    for u in spec["utilisateurs"]:
        n = u["nom"]
        if run(["id", n]).returncode != 0:
            run(["useradd", "-M", "-s", "/usr/sbin/nologin", n], check=True)
            print(f"[+] utilisateur {n}")
        run(["usermod", "-G", ",".join(u["groupes"]), n], check=True)
        if n not in samba_users:
            pw = creds.get(n)
            if not pw:
                pw = getpass.getpass(f"Mot de passe Samba pour {n} : ")
                save_cred(n, pw)
            run(["smbpasswd", "-a", "-s", n], input=f"{pw}\n{pw}\n", check=True)
            print(f"[+] compte Samba {n}")

    for nom, p in spec["partages"].items():
        os.makedirs(p["chemin"], exist_ok=True)
        run(["chown", f"root:{p['groupe']}", p["chemin"]], check=True)
        os.chmod(p["chemin"], 0o2770)

    base = spec["homes"]["chemin"]
    os.makedirs(base, exist_ok=True)
    for u in spec["utilisateurs"]:
        d = os.path.join(base, u["nom"])
        os.makedirs(d, exist_ok=True)
        run(["chown", f"{u['nom']}:{u['nom']}", d], check=True)
        os.chmod(d, 0o700)

    os.makedirs(SHARES_D, exist_ok=True)
    for nom in spec["partages"]:
        rw = [u for u, d in spec["droits"].items() if d.get(nom) in ("rw", "r")]
        ro = [u for u, d in spec["droits"].items() if d.get(nom) == "r"]
        with open(os.path.join(SHARES_D, f"{nom}.conf"), "w") as f:
            f.write("valid users = " + (" ".join(rw) if rw else "nobody") + "\n")
            if ro:
                f.write("read list = " + " ".join(ro) + "\n")

    t = run(["testparm", "-s"])
    if t.returncode != 0:
        sys.exit("smb.conf invalide :\n" + t.stderr)
    run(["systemctl", "reload", "smbd"])
    print("OK : matrice appliquée.")


if __name__ == "__main__":
    main()
