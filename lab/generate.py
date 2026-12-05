#!/usr/bin/env python3
"""Synthetic certification lab for AEGIS (spec §28).

Creates fictitious repositories that resemble the shapes of real projects (a product
monorepo like PROXIMA, an agent orchestrator like REIN, an infrastructure repo like FORMA)
plus a fleet of small services with hundreds of dotenv files. Every credential is a
fictitious canary listed in out/canaries.txt; none is real and none works anywhere.

Deterministic: the same seed produces the same tree. Usage: generate.py [OUT_DIR] [--services N]
"""
import json
import os
import random
import shutil
import subprocess
import sys

SEED = 20261205
rng = random.Random(SEED)
CANARIES = []


def canary(tag=""):
    body = "".join(rng.choice("ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789") for _ in range(18))
    v = f"AEGIS-CANARY-{tag}{body}"
    CANARIES.append(v)
    return v


def w(path, text, mode=None):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    if mode:
        os.chmod(path, mode)


def git(cwd, *args):
    env = dict(os.environ, GIT_AUTHOR_NAME="lab", GIT_AUTHOR_EMAIL="lab@example.invalid", GIT_COMMITTER_NAME="lab",
               GIT_COMMITTER_EMAIL="lab@example.invalid", GIT_AUTHOR_DATE="2026-12-01T00:00:00Z", GIT_COMMITTER_DATE="2026-12-01T00:00:00Z")
    subprocess.run(["git", *args], cwd=cwd, env=env, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def init_repo(path, remote):
    os.makedirs(path, exist_ok=True)
    git(path, "init", "-q", "-b", "main")
    git(path, "config", "commit.gpgsign", "false")
    git(path, "remote", "add", "origin", remote)


def commit_all(path, msg):
    git(path, "add", "-A")
    git(path, "commit", "-q", "-m", msg)


GITIGNORE = ".env\n.env.*\n!.env.example\nnode_modules/\ntarget/\n"


def proxima(root, shared):
    """Product monorepo: API, web, billing worker, CDK infra, edge worker, CI."""
    r = os.path.join(root, "proxima-sim")
    init_repo(r, "https://example.invalid/lab/proxima-sim.git")
    w(f"{r}/.gitignore", GITIGNORE)
    # api (node)
    w(f"{r}/apps/api/package.json", json.dumps({"name": "proxima-api", "version": "1.0.0"}))
    w(f"{r}/apps/api/src/server.ts", "const db = process.env.DATABASE_URL;\nconst stripe = process.env.STRIPE_SECRET_KEY;\nconst llm = process.env.LLM_API_KEY;\nconst port = process.env.PORT ?? '8080';\nconst flags = process.env.FEATURE_FLAGS_URL;\n")
    w(f"{r}/apps/api/.env.example", "DATABASE_URL=\nSTRIPE_SECRET_KEY=\nLLM_API_KEY=\nPORT=8080\nFEATURE_FLAGS_URL=\n")
    w(f"{r}/apps/api/.env", f"DATABASE_URL=postgres://api:{canary('pxdb')}@localhost:5432/proxima\nSTRIPE_SECRET_KEY={shared['stripe_dev']}\nLLM_API_KEY={shared['llm_dev']}\nPORT=8080\n")
    w(f"{r}/apps/api/.env.production", f"DATABASE_URL=postgres://api:{canary('pxdbprod')}@db.internal:5432/proxima\nSTRIPE_SECRET_KEY={shared['stripe_prod']}\nLLM_API_KEY={canary('pxllmprod')}\nPORT=8080\n")
    # web (vite)
    w(f"{r}/apps/web/package.json", json.dumps({"name": "proxima-web"}))
    w(f"{r}/apps/web/src/main.ts", "const api = import.meta.env.VITE_API_URL;\nconst maps = import.meta.env.VITE_MAPS_KEY;\n")
    w(f"{r}/apps/web/.env.local", f"VITE_API_URL=http://localhost:8080\nVITE_MAPS_KEY={canary('pxmaps')}\n")
    # billing (python) — same Stripe key as the API (duplicate value)
    w(f"{r}/services/billing/pyproject.toml", "[project]\nname = \"proxima-billing\"\nversion = \"1.0.0\"\n")
    w(f"{r}/services/billing/billing/main.py", "import os\nSTRIPE = os.environ[\"STRIPE_SECRET_KEY\"]\nWEBHOOK = os.getenv(\"STRIPE_WEBHOOK_SECRET\")\nDB = os.environ.get(\"DATABASE_URL\")\n")
    w(f"{r}/services/billing/.env", f"STRIPE_SECRET_KEY={shared['stripe_dev']}\nSTRIPE_WEBHOOK_SECRET={canary('pxwh')}\nDATABASE_URL=postgres://billing:{canary('pxbilldb')}@localhost:5432/billing\n")
    # infra (CDK reading SSM / Secrets Manager)
    w(f"{r}/infra/package.json", json.dumps({"name": "proxima-infra", "dependencies": {"aws-cdk-lib": "^2"}}))
    w(f"{r}/infra/lib/stack.ts", "import * as ssm from 'aws-cdk-lib/aws-ssm';\nimport * as sm from 'aws-cdk-lib/aws-secretsmanager';\n"
      "const p = ssm.StringParameter.valueForStringParameter(this, '/proxima/prod/api/llm-key');\n"
      "const s = sm.Secret.fromSecretNameV2(this, 'Db', 'proxima/prod/database');\n")
    # edge worker (wrangler)
    w(f"{r}/edge/wrangler.toml", "name = \"proxima-edge\"\nmain = \"src/index.ts\"\n[vars]\nPUBLIC_ORIGIN = \"https://example.invalid\"\n[[kv_namespaces]]\nbinding = \"CACHE\"\nid = \"lab\"\n[env.production.vars]\nPUBLIC_ORIGIN = \"https://prod.example.invalid\"\n")
    w(f"{r}/edge/package.json", json.dumps({"name": "proxima-edge"}))
    w(f"{r}/edge/src/index.ts", "export default { fetch(req: Request, env: any) { return fetch(env.PUBLIC_ORIGIN, { headers: { authorization: env.EDGE_TOKEN } }); } };\n")
    # compose + CI
    w(f"{r}/docker-compose.yml", "services:\n  api:\n    build: apps/api\n    env_file: apps/api/.env\n    environment:\n      - PORT=8080\n      - DATABASE_URL=${DATABASE_URL}\n      - REDIS_URL\n")
    w(f"{r}/.github/workflows/deploy.yml", "on: push\njobs:\n  deploy:\n    runs-on: ubuntu-latest\n    steps:\n      - run: ./deploy.sh\n        env:\n          AWS_ROLE: ${{ vars.AWS_DEPLOY_ROLE }}\n          CF_TOKEN: ${{ secrets.CLOUDFLARE_API_TOKEN }}\n          STRIPE_SECRET_KEY: ${{ secrets.STRIPE_SECRET_KEY }}\n")
    w(f"{r}/.mcp.json", json.dumps({"mcpServers": {"aegis": {"command": "aegis", "args": ["mcp"], "env": {"AEGIS_SESSION_TOKEN": "${AEGIS_SESSION_TOKEN}"}}}}, indent=2))
    commit_all(r, "proxima-sim: initial")
    # worktrees with their own untracked env files (same names, sometimes different values)
    wt_root = os.path.join(root, "proxima-sim-worktrees")
    os.makedirs(wt_root, exist_ok=True)
    for i, branch in enumerate(["feature/checkout", "fix/billing-retry", "exp/edge-cache"]):
        wt = os.path.join(wt_root, branch.split("/")[-1])
        git(r, "worktree", "add", "-q", "-b", branch, wt)
        w(f"{wt}/apps/api/.env", f"DATABASE_URL=postgres://api:{canary('pxwt%d' % i)}@localhost:5432/proxima_{i}\nSTRIPE_SECRET_KEY={shared['stripe_dev']}\nLLM_API_KEY={shared['llm_dev']}\nPORT={8081 + i}\n")
    return r


def rein(root, shared):
    """Agent orchestrator: MCP configs for several agent CLIs, Rust + Python workers."""
    r = os.path.join(root, "rein-sim")
    init_repo(r, "https://example.invalid/lab/rein-sim.git")
    w(f"{r}/.gitignore", GITIGNORE)
    w(f"{r}/Cargo.toml", "[package]\nname = \"rein-sim\"\nversion = \"0.1.0\"\nedition = \"2021\"\n")
    w(f"{r}/src/main.rs", "fn main() {\n    let key = std::env::var(\"LLM_API_KEY\").unwrap();\n    let gh = std::env::var(\"GITHUB_TOKEN\").ok();\n    let hook = env!(\"BUILD_CHANNEL\");\n}\n")
    w(f"{r}/.env", f"LLM_API_KEY={shared['llm_dev']}\nGITHUB_TOKEN={canary('rngh')}\nORCHESTRATOR_SIGNING_KEY={canary('rnsign')}\n")
    w(f"{r}/.env.example", "LLM_API_KEY=\nGITHUB_TOKEN=\nORCHESTRATOR_SIGNING_KEY=\n")
    w(f"{r}/.mcp.json", json.dumps({"mcpServers": {"aegis": {"command": "aegis", "args": ["mcp"]}, "github": {"command": "gh-mcp", "env": {"GITHUB_TOKEN": "${GITHUB_TOKEN}"}}}}, indent=2))
    w(f"{r}/.codex/config.toml", "[mcp_servers.aegis]\ncommand = \"aegis\"\nargs = [\"mcp\"]\n[mcp_servers.aegis.env]\nAEGIS_SESSION_TOKEN = \"set-by-admin\"\n")
    w(f"{r}/.claude/settings.json", json.dumps({"env": {"BUILD_CHANNEL": "lab"}}, indent=2))
    w(f"{r}/workers/summarize.py", "import os\nkey = os.environ['LLM_API_KEY']\n")
    # an aegis.yaml with an alias cycle and a broken ref, for validation tests
    w(f"{r}/aegis.yaml", "version: 1\nproject: rein-sim\nenvironment: development\nconfiguration:\n"
      "  BUILD_CHANNEL: { value: lab }\n"
      "  LLM_API_KEY: { ref: \"aegis://shared/dev/llm/api-key\", access: runtime }\n"
      "  GITHUB_TOKEN: { ref: \"aegis://rein/dev/github/token-does-not-exist\", access: runtime }\n"
      "  CYCLE_A: { alias: CYCLE_B, required: false }\n"
      "  CYCLE_B: { alias: CYCLE_A, required: false }\n")
    commit_all(r, "rein-sim: initial")
    wt = os.path.join(root, "rein-sim-worktrees", "agent-run-42")
    git(r, "worktree", "add", "-q", "-b", "agent/run-42", wt)
    w(f"{wt}/.env", f"LLM_API_KEY={canary('rnwt')}\nGITHUB_TOKEN={canary('rnwtgh')}\n")
    return r


def forma(root, shared):
    """Infrastructure repo: Terraform, tfvars, SOPS-encrypted config."""
    r = os.path.join(root, "forma-sim")
    init_repo(r, "https://example.invalid/lab/forma-sim.git")
    w(f"{r}/.gitignore", "*.tfstate\n.terraform/\n")
    w(f"{r}/main.tf", 'variable "db_password" {\n  type      = string\n  sensitive = true\n}\n\n'
      'variable "region" {\n  type    = string\n  default = "us-east-1"\n}\n\n'
      'resource "aws_ssm_parameter" "llm" {\n  name  = "/forma/prod/llm-key"\n  type  = "SecureString"\n  value = var.llm_key\n}\n\n'
      'resource "aws_secretsmanager_secret" "db" {\n  name = "forma/prod/db"\n}\n\n'
      'resource "github_actions_secret" "deploy" {\n  repository      = "forma-sim"\n  secret_name     = "DEPLOY_KEY"\n  plaintext_value = var.deploy_key\n}\n')
    w(f"{r}/prod.tfvars", f'region = "us-east-1"\ndb_password = "{canary("fmtf")}"\n')
    w(f"{r}/config/secrets.enc.yaml", "database:\n  password: ENC[AES256_GCM,data:bGFiLWRhdGE=,iv:aXY=,tag:dGFn,type:str]\n"
      "api_key: ENC[AES256_GCM,data:bGFi,iv:aXY=,tag:dGFn,type:str]\n"
      "sops:\n  age:\n    - recipient: age1labrecipientxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n  lastmodified: \"2026-12-01T00:00:00Z\"\n  mac: ENC[AES256_GCM,data:bWFj,iv:aXY=,tag:dGFn,type:str]\n  version: 3.9.0\n")
    w(f"{r}/.env", f"AWS_PROFILE=lab\nTF_VAR_deploy_key={canary('fmdeploy')}\n")
    commit_all(r, "forma-sim: initial")
    return r


def fleet(root, n, shared):
    """Many small services: 3 dotenv files + example each (hundreds of files)."""
    base = os.path.join(root, "fleet")
    common = ["DATABASE_URL", "REDIS_URL", "SENTRY_DSN", "LOG_LEVEL", "PORT", "SERVICE_TOKEN", "QUEUE_URL"]
    for i in range(1, n + 1):
        name = f"svc-{i:03d}"
        d = os.path.join(base, name)
        w(f"{d}/package.json", json.dumps({"name": name}))
        w(f"{d}/index.js", "".join(f"process.env.{k};\n" for k in common))
        w(f"{d}/.env.example", "".join(f"{k}=\n" for k in common))
        for env in ["", ".staging", ".production"]:
            lines = [
                f"DATABASE_URL=postgres://{name}:{canary('fl')}@db/{name}",
                "REDIS_URL=redis://localhost:6379",
                f"SENTRY_DSN={shared['sentry']}",  # same value everywhere: duplicate group
                f"LOG_LEVEL={'debug' if env == '' else 'info'}",
                f"PORT={3000 + i}",
                f"SERVICE_TOKEN={canary('fltok')}",
            ]
            if i % 7 == 0:
                lines.append(f"STRIPE_SECRET_KEY={shared['stripe_dev']}")
            w(f"{d}/.env{env}", "\n".join(lines) + "\n")
        # excluded directory: must never be scanned
        if i % 25 == 0:
            w(f"{d}/node_modules/dep/.env", f"SHOULD_NEVER_BE_INDEXED={canary('excl')}\n")


def hostile(root, outside):
    """Symlink escape and symlink loop: the scanner must not follow either."""
    w(f"{outside}/escaped.env", f"OUTSIDE_ROOT_SECRET={canary('escape')}\n")
    d = os.path.join(root, "hostile")
    os.makedirs(d, exist_ok=True)
    w(f"{d}/package.json", json.dumps({"name": "hostile"}))
    os.symlink(os.path.join(outside, "escaped.env"), os.path.join(d, ".env"))
    os.symlink(outside, os.path.join(d, "outside-dir"))
    os.makedirs(os.path.join(d, "loop"), exist_ok=True)
    os.symlink("..", os.path.join(d, "loop", "again"))


def main():
    out = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 and not sys.argv[1].startswith("--") else os.path.join(os.path.dirname(__file__), "out"))
    n = 100
    if "--services" in sys.argv:
        n = int(sys.argv[sys.argv.index("--services") + 1])
    if os.path.exists(out):
        shutil.rmtree(out)
    code = os.path.join(out, "code")
    os.makedirs(code)
    shared = {"stripe_dev": canary("stripe"), "stripe_prod": canary("stripeprod"), "llm_dev": canary("llm"), "sentry": canary("sentry")}
    proxima(code, shared)
    rein(code, shared)
    forma(code, shared)
    fleet(code, n, shared)
    hostile(code, os.path.join(out, "outside"))
    w(os.path.join(out, "canaries.txt"), "\n".join(CANARIES) + "\n", 0o600)
    w(os.path.join(out, "shared.json"), json.dumps(shared, indent=2), 0o600)
    dotenvs = sum(1 for dp, dn, fn in os.walk(code) for f in fn if f.startswith(".env"))
    print(json.dumps({"out": out, "services": n, "dotenv_files": dotenvs, "canaries": len(CANARIES)}))


if __name__ == "__main__":
    main()
