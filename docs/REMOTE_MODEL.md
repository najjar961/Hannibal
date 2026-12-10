# Laptop + home PC: running the model remotely

Hannibal's orchestrator and its model don't have to be on the same machine.
The setup this guide covers:

| machine | runs |
|---|---|
| **MacBook Air (M4, 16 GB)** | orchestrator, scope-locked wraith containers (OrbStack), dashboard, HTB/THM VPN |
| **Home PC (RTX 3060, 32 GB RAM)** | LM Studio serving `qwen3.6-35b-a3b`, OpenAI-compatible on `:1234` |

Why the split: at 4-bit the 35B-A3B model needs ~20 GB, but macOS only lets the
Air's GPU use about 11–12 GB of its 16 GB. On the PC the model fits in
RAM plus partial GPU offload, and because only ~3B parameters are active per
token it stays fast.

**Travelling:** leave the PC on at home. The laptop reaches it over
**Tailscale** (an encrypted WireGuard mesh), not via an open router port, so the
same address works at home, in a café, or abroad.

```
 MacBook ──(Tailscale / WireGuard)──▶ home PC :1234  (LM Studio)
    │
    └──(HTB/THM OpenVPN)──▶ lab targets   ← wraith containers, egress locked to scope
```

---

## 1. Home PC (Windows) — once

1. **LM Studio server.** Load `qwen3.6-35b-a3b`, open the *Developer* tab, start
   the server, and enable **Serve on Local Network**. If your LM Studio version
   lets you require an API token, turn that on and put the token in
   `HANNIBAL_API_KEY` on the Mac.
2. **Keep it running unattended.** In LM Studio's settings, enable starting the
   server automatically on launch and loading the model when the app starts
   (exact wording depends on your version), then add LM Studio to Windows startup.
3. **Tailscale.** Install it from tailscale.com and sign in. Note the PC's
   address with `tailscale ip -4` (a `100.x.y.z` IP) or its MagicDNS name
   (`<pc-name>.<tailnet>.ts.net`).
4. **Never sleep.** Settings → System → Power → *Screen and sleep*: set
   "When plugged in, put my device to sleep after" to **Never**. (The screen
   can still turn off.) Windows Update can restart the PC: set *Active hours*,
   or pause updates while you're away.
5. **Firewall: Tailscale only.** Allow `:1234` from the Tailscale range and
   your LAN only, from an admin PowerShell:
   ```powershell
   New-NetFirewallRule -DisplayName "LM Studio (Tailscale+LAN)" -Direction Inbound `
     -Protocol TCP -LocalPort 1234 -Action Allow `
     -RemoteAddress 100.64.0.0/10,LocalSubnet
   ```
   Do **not** port-forward 1234 on your router. Prompts carry scope and
   findings; they should only travel over the tunnel.
6. *(Optional)* In the Tailscale admin console, use an ACL so that only your
   MacBook can reach `pc:1234`.

## 2. MacBook — once

```bash
git clone https://github.com/najjar961/Hannibal && cd Hannibal
bash scripts/setup-mac.sh --pc <pc-name>.<tailnet>.ts.net
```

The script installs Python, OrbStack, Tailscale and nmap via Homebrew, creates
`.venv` with the `hannibal` command, builds the arm64 wraith image, and writes
`~/.hannibal.env` (sourced from `~/.zshrc`):

```bash
export HANNIBAL_BACKEND=openai
export HANNIBAL_BASE_URL=http://<pc>.ts.net:1234/v1
export HANNIBAL_MODEL=qwen3.6-35b-a3b
```

These are now the defaults for `run`, `retest`, `watch`, `eval` and `doctor`.
An explicit `--backend/--base-url/--model` still overrides them. Open the
Tailscale app once and sign in with the same account as the PC.

## 3. Every session

```bash
cd Hannibal && source .venv/bin/activate
hannibal doctor        # ✓ model endpoint [tailscale] · ✓ docker · ✓ wraith image
# connect the HTB/THM VPN, then:
hannibal run -o "enumerate the box" -s 10.10.11.20 --execute --sandbox
hannibal serve hannibal_run          # http://127.0.0.1:8787
```

`hannibal doctor` sends no prompt; it only lists `/models`. It reports
whether the PC answered, the round-trip time, whether your model is loaded, and
what kind of route you're on (`loopback`, `private`, `tailscale`, `public`).
It warns loudly if the endpoint is a public address over plain HTTP.

## Troubleshooting

| `doctor` says | fix |
|---|---|
| `no answer … Connection refused` | LM Studio server not started, or *Serve on Local Network* off |
| `no answer … timed out` | PC asleep/off, Tailscale disconnected on either side (`tailscale status`), or the firewall rule is missing |
| `could not resolve the endpoint host` | MagicDNS off. Use the `100.x` IP instead of the name |
| `model … not in the server's list` | load the model in LM Studio, or set `HANNIBAL_MODEL` to the exact id it shows |
| `HTTP 401` | LM Studio wants a token: set `HANNIBAL_API_KEY` |
| `slow link` | hotel Wi-Fi. Planning rounds will be slow; raise `--max-seconds` |
| `daemon isn't running` | open OrbStack |

**If the PC is unreachable on the road:** fall back to a small local MLX
model on the Mac via LM Studio (7–8B class). Then run
`hannibal run … --base-url http://localhost:1234/v1 --model <small-model>`.
It handles worker-level planning; expect more rule fallbacks (the
`AUTONOMY:` line will show them).
