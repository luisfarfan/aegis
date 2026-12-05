#!/usr/bin/env python3
"""Minimal MCP test agent: talks to `aegis mcp` over stdio exactly like an MCP client.

Usage: mcp_agent.py AEGIS_BIN TRANSCRIPT.jsonl TOOL '{"json":"args"}' [--legacy]
The session token comes from AEGIS_SESSION_TOKEN (issued by the human). Every message in
both directions is appended to the transcript, which the canary sweep inspects.
Prints the tool's structuredContent and exits 0 if isError is false, 3 otherwise.
"""
import json
import subprocess
import sys

bin_, transcript, tool, args = sys.argv[1], sys.argv[2], sys.argv[3], json.loads(sys.argv[4])
legacy = "--legacy" in sys.argv
p = subprocess.Popen([bin_, "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
log = open(transcript, "a")


def rpc(msg, expect=True):
    line = json.dumps(msg)
    log.write(json.dumps({"dir": "agent->aegis", "msg": msg}) + "\n")
    p.stdin.write(line + "\n")
    p.stdin.flush()
    if not expect:
        return None
    resp = json.loads(p.stdout.readline())
    log.write(json.dumps({"dir": "aegis->agent", "msg": resp}) + "\n")
    return resp


meta = {}
if legacy:
    rpc({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "lab-agent", "version": "1"}}})
    rpc({"jsonrpc": "2.0", "method": "notifications/initialized"}, expect=False)
else:
    rpc({"jsonrpc": "2.0", "id": 0, "method": "server/discover", "params": {}})
    meta = {"_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientInfo": {"name": "lab-agent", "version": "1"}}}
tools = rpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": dict(meta)})
names = [t["name"] for t in tools["result"]["tools"]]
assert not any(n in names for n in ("get_secret", "read_secret", "exec", "run_command")), names
r = rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": tool, "arguments": args, **meta}})
p.stdin.close()
p.wait(timeout=10)
log.close()
if "error" in r:
    print(json.dumps(r["error"], indent=2))
    sys.exit(4)
print(json.dumps(r["result"]["structuredContent"], indent=2))
sys.exit(3 if r["result"]["isError"] else 0)
