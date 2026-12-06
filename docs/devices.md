# Moving secrets between your devices

AEGIS runs one vault per machine. To use the same development secrets on your Mac and your
Lenovo, transfer the ones you choose, explicitly, as an encrypted and signed file. Nothing
syncs on its own. Private keys never leave their machine. Design: ADR 0018.

## One-time setup

On each machine, create its identity and print its card. A card holds public keys only:

```sh
aegis device card --name mac        # on the Mac
aegis device card --name lenovo     # on the Lenovo
```

Copy each card line to the other machine and add it. Compare the fingerprint it shows
with the fingerprint printed on the other screen:

```sh
aegis device add lenovo --card lenovo.card    # on the Mac
aegis device add mac --card mac.card          # on the Lenovo
```

Decide what may flow. Grants name a namespace and an environment; nothing else is sent:

```sh
aegis device grant lenovo 'aegis://proxima/development/*'   # on the Mac
aegis device grant mac 'aegis://proxima/development/*'      # on the Lenovo
```

## Each transfer

```sh
aegis device export lenovo --out proxima-dev.age     # Mac: encrypted to the Lenovo, signed
# move the file however you like (USB, AirDrop, a share)
aegis device import proxima-dev.age --dry-run        # Lenovo: see the plan
aegis device import proxima-dev.age                  # Lenovo: apply it
```

An import refuses a package that:

- was made for another device;
- comes from a device it does not know;
- carries a signature that does not verify;
- comes from a revoked device;
- was already applied or is older than the last one applied;
- carries refs outside its grants.

If a ref changed on both machines, nothing is applied until you choose `--prefer local` or
`--prefer incoming`. Earlier values stay in the version history.

## When a device is lost or replaced

```sh
aegis device revoke lenovo
```

Nothing flows to or from it again. **Revoking cannot make a device forget what it already
received.** The command lists every ref that was sent to it. If the device is lost or no
longer trusted, rotate those credentials at their source (Stripe, GitHub, your database):
AEGIS cannot do that for you.
