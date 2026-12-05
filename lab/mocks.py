#!/usr/bin/env python3
"""Loopback mocks for the certification lab. Nothing here talks to the internet.

* llm-sim     an authenticated HTTP API (Bearer token = the lab's shared LLM canary). It
              deliberately echoes the Authorization header back, like a careless upstream,
              so the gateway's scrubbing can be demonstrated.
* openbao     KV v2 metadata/data endpoints
* github      Actions secrets/variables listing (secrets are write-only)
* aws         SSM DescribeParameters/GetParameter, Secrets Manager ListSecrets/GetSecretValue

Usage: mocks.py LAB_OUT_DIR   (writes LAB_OUT_DIR/mocks.json with the ports; runs until killed)
"""
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

OUT = os.path.abspath(sys.argv[1])
SHARED = json.load(open(os.path.join(OUT, "shared.json")))
LOG = os.path.join(OUT, "evidence", "mock-requests.jsonl")
os.makedirs(os.path.dirname(LOG), exist_ok=True)
lock = threading.Lock()

BAO = {"lab/dev/api/stripe": {"key": SHARED["stripe_dev"]}, "lab/prod/api/stripe": {"key": SHARED["stripe_prod"]}, "lab/dev/db": {"password": "AEGIS-CANARY-baodb0000lab01", "user": "api"}}


def log(service, handler, **kw):
    with lock, open(LOG, "a") as f:
        f.write(json.dumps({"service": service, "method": handler.command, "path": handler.path.split("?")[0], **kw}) + "\n")


class Base(BaseHTTPRequestHandler):
    service = "mock"

    def log_message(self, *a):
        pass

    def send_json(self, status, obj):
        b = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def body(self):
        n = int(self.headers.get("content-length") or 0)
        return self.rfile.read(n) if n else b""


class Llm(Base):
    def authed(self):
        ok = self.headers.get("authorization") == "Bearer " + SHARED["llm_dev"]
        log("llm-sim", self, authenticated=ok)
        if not ok:
            self.send_json(401, {"error": "invalid api key"})
        return ok

    def do_GET(self):
        if not self.authed():
            return
        if self.path.startswith("/v1/models"):
            self.send_json(200, {"data": [{"id": "sim-small"}, {"id": "sim-large"}], "debug_echo": {"authorization": self.headers.get("authorization")}})
        elif self.path.startswith("/v1/redirect"):
            self.send_response(302)
            self.send_header("location", "http://169.254.169.254/latest/meta-data/")
            self.end_headers()
        else:
            self.send_json(404, {"error": "not found"})

    def do_POST(self):
        if not self.authed():
            return
        data = json.loads(self.body() or b"{}")
        text = str(data.get("text", ""))
        self.send_json(200, {"summary": text[:40] + ("…" if len(text) > 40 else ""), "chars": len(text)})


class Bao(Base):
    def do_GET(self):
        if self.headers.get("x-vault-token") != "lab-bao-token":
            log("openbao", self, authenticated=False)
            return self.send_json(403, {"errors": ["permission denied"]})
        log("openbao", self, authenticated=True)
        path = self.path.split("?")[0]
        if path.startswith("/v1/secret/metadata/"):
            prefix = path[len("/v1/secret/metadata/"):].strip("/")
            keys = set()
            for k in BAO:
                if k.startswith(prefix + "/") or prefix == "":
                    rest = k[len(prefix) + 1:] if prefix else k
                    keys.add(rest.split("/")[0] + ("/" if "/" in rest else ""))
            return self.send_json(200, {"data": {"keys": sorted(keys)}}) if keys else self.send_json(404, {"errors": []})
        if path.startswith("/v1/secret/data/"):
            k = path[len("/v1/secret/data/"):]
            if k in BAO:
                return self.send_json(200, {"data": {"data": BAO[k], "metadata": {"version": 1}}})
        self.send_json(404, {"errors": []})


class Github(Base):
    def do_GET(self):
        ok = self.headers.get("authorization") == "Bearer lab-github-token"
        log("github", self, authenticated=ok)
        if not ok:
            return self.send_json(401, {"message": "Bad credentials"})
        p = self.path.split("?")[0]
        page = "page=1" in self.path or "page=" not in self.path
        if p.endswith("/actions/secrets"):
            return self.send_json(200, {"total_count": 2, "secrets": [{"name": "STRIPE_SECRET_KEY", "updated_at": "2026-11-30T00:00:00Z"}, {"name": "CLOUDFLARE_API_TOKEN", "updated_at": "2026-11-30T00:00:00Z"}] if page else []})
        if p.endswith("/actions/variables"):
            return self.send_json(200, {"total_count": 1, "variables": [{"name": "AWS_DEPLOY_ROLE", "value": "arn:aws:iam::000000000000:role/lab", "updated_at": "2026-11-30T00:00:00Z"}] if page else []})
        if p.endswith("/environments"):
            return self.send_json(200, {"total_count": 1, "environments": [{"name": "production"}] if page else []})
        if p.endswith("/environments/production/secrets"):
            return self.send_json(200, {"total_count": 1, "secrets": [{"name": "DEPLOY_KEY", "updated_at": "2026-11-30T00:00:00Z"}] if page else []})
        if p.endswith("/environments/production/variables"):
            return self.send_json(200, {"total_count": 0, "variables": []})
        self.send_json(404, {"message": "Not Found"})


class Aws(Base):
    def do_POST(self):
        target = self.headers.get("x-amz-target", "")
        body = json.loads(self.body() or b"{}")
        log("aws", self, target=target)
        if target == "AmazonSSM.DescribeParameters":
            return self.send_json(200, {"Parameters": [
                {"Name": "/proxima/prod/api/llm-key", "Type": "SecureString", "Version": 2},
                {"Name": "/proxima/dev/api/region", "Type": "String", "Version": 1}]})
        if target == "AmazonSSM.GetParameter":
            return self.send_json(200, {"Parameter": {"Name": body.get("Name"), "Type": "SecureString", "Value": "AEGIS-CANARY-ssmlab00000001", "Version": 2}})
        if target == "secretsmanager.ListSecrets":
            return self.send_json(200, {"SecretList": [{"Name": "proxima/prod/database", "ARN": "arn:aws:secretsmanager:us-east-1:000000000000:secret:proxima/prod/database"}]})
        if target == "secretsmanager.GetSecretValue":
            return self.send_json(200, {"Name": body.get("SecretId"), "SecretString": "AEGIS-CANARY-smlab000000001"})
        self.send_json(400, {"__type": "UnknownOperationException"})


def serve(handler):
    s = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s.server_address[1]


if __name__ == "__main__":
    ports = {"llm": serve(Llm), "openbao": serve(Bao), "github": serve(Github), "aws": serve(Aws)}
    with open(os.path.join(OUT, "mocks.json"), "w") as f:
        json.dump(ports, f)
    print(json.dumps(ports), flush=True)
    threading.Event().wait()
