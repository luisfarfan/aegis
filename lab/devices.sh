#!/usr/bin/env bash
# Multi-device certification (spec §13, ADR 0018): two independent local AEGIS homes play
# the developer's Mac and Lenovo; a third home plays a device that was never trusted.
# Everything is synthetic: fictitious canary values, temporary homes, nothing leaves disk.
#
# Usage: lab/devices.sh [--skip-build]   Evidence: lab/out/devices/
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=$PWD/lab/out/devices
rm -rf "$OUT" && mkdir -p "$OUT"
[ "${1:-}" = --skip-build ] || cargo build -q --release -p aegis-cli
B=$PWD/target/release/aegis
MARKERS=(AEGIS_SESSION_TOKEN AEGIS_AGENT AI_AGENT CLAUDECODE CLAUDE_CODE_ENTRYPOINT CLAUDE_CODE_SESSION_ID CLAUDE_PID CODEX_SANDBOX CODEX_SANDBOX_NETWORK_DISABLED GEMINI_CLI CURSOR_AGENT)
UNSET=(); for m in "${MARKERS[@]}"; do UNSET+=(-u "$m"); done
mac() { env "${UNSET[@]}" AEGIS_HOME="$OUT/mac" "$B" "$@"; }
lenovo() { env "${UNSET[@]}" AEGIS_HOME="$OUT/lenovo" "$B" "$@"; }
intruder() { env "${UNSET[@]}" AEGIS_HOME="$OUT/intruder" "$B" "$@"; }
LOG=$OUT/devices.txt
PASS=0; FAIL=0
ok() { echo "PASS $*" | tee -a "$LOG"; PASS=$((PASS+1)); }
bad() { echo "FAIL $*" | tee -a "$LOG"; FAIL=$((FAIL+1)); }
refused() { # refused "what" "expected message regex" cmd...
  local what=$1 re=$2; shift 2
  if out=$("$@" 2>&1); then bad "$what (succeeded: $out)"; elif grep -Eq "$re" <<<"$out"; then ok "$what"; else bad "$what (unexpected: $out)"; fi
}
canary() { printf 'AEGIS-CANARY-dev-%s' "$(openssl rand -hex 12)"; }
sha() { shasum -a 256 | cut -d' ' -f1; }

echo "== multi-device certification $(date -u +%FT%TZ)" | tee "$LOG"
for d in mac lenovo intruder; do "$d" init --backend file >/dev/null; done
ok "three independent vaults (each with its own identity, nothing shared)"

C1=$(canary); C2=$(canary); C3=$(canary); CPROD=$(canary); COTHER=$(canary)
printf '%s\n%s\n%s\n%s\n%s\n' "$C1" "$C2" "$C3" "$CPROD" "$COTHER" > "$OUT/canaries.txt"
printf '%s' "$C1" | mac secret put aegis://proxima/development/stripe/secret-key >/dev/null
printf '%s' "$C2" | mac secret put aegis://proxima/development/llm/api-key >/dev/null
printf '%s' "$CPROD" | mac secret put aegis://proxima/production/stripe/secret-key >/dev/null
printf '%s' "$COTHER" | mac secret put aegis://rein/development/github/token >/dev/null

echo "== device identities and cards (public keys only)" | tee -a "$LOG"
mac device card --name mac --json > "$OUT/mac.card.json"
lenovo device card --name lenovo --json > "$OUT/lenovo.card.json"
intruder device card --name intruder --json > "$OUT/intruder.card.json"
jq -r .card "$OUT/mac.card.json" > "$OUT/mac.card"
jq -r .card "$OUT/lenovo.card.json" > "$OUT/lenovo.card"
jq -r .card "$OUT/intruder.card.json" > "$OUT/intruder.card"
if grep -q "AGE-SECRET-KEY" "$OUT"/*.card; then bad "a card contains a private key"; else ok "cards carry public keys only"; fi
[ "$(jq -r .id "$OUT/mac.card.json")" != "$(jq -r .id "$OUT/lenovo.card.json")" ] && ok "independent device ids ($(jq -r .fingerprint "$OUT/mac.card.json") / $(jq -r .fingerprint "$OUT/lenovo.card.json"))"
refused "adding a card without confirming its fingerprint (no terminal)" "confirmation required" mac device add lenovo --card "$OUT/lenovo.card"
mac device add lenovo --card "$OUT/lenovo.card" --yes >/dev/null
lenovo device add mac --card "$OUT/mac.card" --yes >/dev/null
refused "a device cannot add its own card" "own card" mac device add self --card "$OUT/mac.card" --yes
refused "an agent cannot register a device" "human" env AEGIS_AGENT=x AEGIS_HOME="$OUT/mac" "$B" device add x --card "$OUT/intruder.card" --yes

echo "== nothing flows without a grant; grants never span namespaces or environments" | tee -a "$LOG"
refused "export with no grant" "nothing is granted" mac device export lenovo --out "$OUT/p0.age"
refused "a grant on the whole vault" "namespace and an environment|starts with" mac device grant lenovo 'aegis://*'
refused "a grant across environments" "namespace and an environment|single \\*" mac device grant lenovo 'aegis://proxima/*'
mac device grant lenovo 'aegis://proxima/development/*' >/dev/null
lenovo device grant mac 'aegis://proxima/development/*' >/dev/null
ok "both sides granted aegis://proxima/development/* only"

echo "== package 1: Mac -> Lenovo" | tee -a "$LOG"
mac --json device export lenovo --out "$OUT/p1.age" | tee "$OUT/p1.json" | jq -c '{seq, refs}' | tee -a "$LOG"
n=$(jq '.refs | length' "$OUT/p1.json")
[ "$n" = 2 ] && ok "package holds exactly the 2 granted refs (production and other namespaces excluded)" || bad "package holds $n refs"
for c in "$C1" "$C2" "$CPROD" "$COTHER"; do if grep -aq "$c" "$OUT/p1.age"; then bad "plaintext value in the package file"; fi; done
ok "no plaintext value in the package file"
if grep -aq "AGE-SECRET-KEY" "$OUT/p1.age"; then bad "private key material in the package"; else ok "no private key in the package"; fi
refused "a device that is not the recipient cannot open it" "cannot decrypt" intruder device import "$OUT/p1.age"
lenovo --json device import "$OUT/p1.age" --dry-run | jq -c '[.entries[] | {ref, action}]' | tee -a "$LOG"
lenovo --json secret list | jq -e 'length == 0' >/dev/null && ok "dry run writes nothing"
lenovo --json device import "$OUT/p1.age" | jq -c '[.entries[] | {ref, action}]' | tee -a "$LOG"
v1=$(env "${UNSET[@]}" AEGIS_HOME="$OUT/lenovo" "$B" secret list --json | jq -r '.[].ref' | sort | tr '\n' ' ')
[ "$v1" = "aegis://proxima/development/llm/api-key aegis://proxima/development/stripe/secret-key " ] && ok "lenovo has exactly the two granted refs" || bad "lenovo refs: $v1"
cat > "$OUT/aegis.yaml" <<'EOF'
version: 1
project: proxima
environment: development
configuration:
  STRIPE_SECRET_KEY:
    ref: aegis://proxima/development/stripe/secret-key
    access: runtime
EOF
mkdir -p "$OUT/app" && mv "$OUT/aegis.yaml" "$OUT/app/aegis.yaml"
got=$(lenovo run --manifest "$OUT/app/aegis.yaml" --env development -- sh -c 'printf %s "$STRIPE_SECRET_KEY"' | sha)
[ "$got" = "$(printf %s "$C1" | sha)" ] && ok "lenovo injects the transferred value (sha256 matches the Mac's)" || bad "value mismatch on lenovo"

echo "== replay, tampering, impersonation" | tee -a "$LOG"
refused "replaying package 1" "not newer than #1" lenovo device import "$OUT/p1.age"
cp "$OUT/p1.age" "$OUT/tampered.age"; printf '\x00' | dd of="$OUT/tampered.age" bs=1 seek=$(( $(wc -c <"$OUT/tampered.age") - 20 )) conv=notrunc 2>/dev/null
refused "a tampered package" "cannot decrypt|rejected" lenovo device import "$OUT/tampered.age"
# The intruder knows Lenovo's public card and forges a package "from mac" with its own key.
intruder device add lenovo --card "$OUT/lenovo.card" --yes >/dev/null
intruder device grant lenovo 'aegis://proxima/development/*' >/dev/null
printf '%s' "$C3" | intruder secret put aegis://proxima/development/stripe/secret-key >/dev/null
intruder device export lenovo --out "$OUT/forged.age" >/dev/null
refused "a package from an unknown device" "does not know" lenovo device import "$OUT/forged.age"

echo "== conflicts and versions" | tee -a "$LOG"
C1b=$(canary); C1c=$(canary); printf '%s\n%s\n' "$C1b" "$C1c" >> "$OUT/canaries.txt"
printf '%s' "$C1b" | mac secret put aegis://proxima/development/stripe/secret-key >/dev/null
mac device export lenovo --out "$OUT/p2.age" >/dev/null
lenovo --json device import "$OUT/p2.age" | jq -c '[.entries[] | {ref, action}]' | tee -a "$LOG" | grep '"update"' >/dev/null && ok "a newer value from the Mac updates Lenovo (no local change)"
# both sides change the same ref
printf '%s' "$C1c" | mac secret put aegis://proxima/development/stripe/secret-key >/dev/null
printf '%s' "$(canary)" | lenovo secret put aegis://proxima/development/stripe/secret-key >/dev/null
mac device export lenovo --out "$OUT/p3.age" >/dev/null
refused "a change on both devices is not applied silently" "conflicting" lenovo device import "$OUT/p3.age"
lenovo --json device import "$OUT/p3.age" --prefer local | jq -c '[.entries[] | {ref, action}]' | tee -a "$LOG" | grep kept-local >/dev/null && ok "--prefer local keeps Lenovo's value"
mac device export lenovo --out "$OUT/p4.age" >/dev/null
lenovo --json device import "$OUT/p4.age" --prefer incoming | jq -c '[.entries[] | {ref, action}]' | tee -a "$LOG" >/dev/null
got=$(lenovo run --manifest "$OUT/app/aegis.yaml" --env development -- sh -c 'printf %s "$STRIPE_SECRET_KEY"' | sha)
[ "$got" = "$(printf %s "$C1c" | sha)" ] && ok "--prefer incoming applies the Mac's value" || bad "prefer incoming did not apply"
vers=$(lenovo --json describe aegis://proxima/development/stripe/secret-key | jq '[.versions[].version] | length')
[ "$vers" -ge 4 ] && ok "every value stays in the version history ($vers versions on Lenovo)" || bad "versions: $vers"

echo "== the other direction is independent: Lenovo -> Mac" | tee -a "$LOG"
C4=$(canary); echo "$C4" >> "$OUT/canaries.txt"
printf '%s' "$C4" | lenovo secret put aegis://proxima/development/maps/key >/dev/null
lenovo device export mac --only 'aegis://proxima/development/maps/*' --out "$OUT/l1.age" >/dev/null
mac --json device import "$OUT/l1.age" | jq -c '[.entries[] | {ref, action}]' | tee -a "$LOG" | grep '"new"' >/dev/null && ok "Lenovo -> Mac with --only (sequence numbers per direction)"
mac device ungrant lenovo 'aegis://proxima/development/*' >/dev/null
mac device grant lenovo 'aegis://proxima/development/stripe/*' >/dev/null
lenovo device export mac --out "$OUT/l2.age" >/dev/null
refused "the receiver refuses refs it did not grant to that sender" "does not accept" mac device import "$OUT/l2.age"

echo "== revocation" | tee -a "$LOG"
mac --json device revoke lenovo --yes | tee "$OUT/revoke.json" | jq -c . | tee -a "$LOG"
jq -e '.known_refs | index("aegis://proxima/development/stripe/secret-key")' "$OUT/revoke.json" >/dev/null && ok "revoke lists the refs Lenovo already knows (rotate upstream: revocation cannot make it forget)"
refused "no export to a revoked device" "revoked" mac device export lenovo --out "$OUT/p5.age"
lenovo device export mac --only 'aegis://proxima/development/stripe/*' --out "$OUT/l3.age" >/dev/null
refused "no import from a revoked device" "revoked" mac device import "$OUT/l3.age"

echo "== audit and leak sweep" | tee -a "$LOG"
for d in mac lenovo; do "$d" audit verify >/dev/null && ok "$d audit chain verifies"; done
acts=$(mac --json audit list --limit 100 | jq -r '[.[].action | select(startswith("device."))] | unique | join(",")')
echo "mac device events: $acts" | tee -a "$LOG"
[[ "$acts" == *device.export* && "$acts" == *device.import* && "$acts" == *device.revoke* && "$acts" == *device.add* ]] && ok "device operations are audited"
leaks=0
while read -r c; do
  [ -n "$c" ] || continue
  for d in mac lenovo intruder; do
    if grep -rqa --exclude-dir=vault "$c" "$OUT/$d" 2>/dev/null; then leaks=$((leaks+1)); echo "  leak in $d" >>"$LOG"; fi
  done
  if grep -qa "$c" "$LOG" "$OUT"/*.json "$OUT"/*.card 2>/dev/null; then leaks=$((leaks+1)); fi
done < "$OUT/canaries.txt"
[ $leaks = 0 ] && ok "no value in registries, audit logs, evidence or cards ($(wc -l <"$OUT/canaries.txt" | tr -d ' ') canaries)" || bad "$leaks leaks"
echo "== $PASS passed, $FAIL failed" | tee -a "$LOG"
[ $FAIL = 0 ]
