# NemesIIS (CVE-2026-142748) Vulnerable IIS Lab - Windows x64

A one-script build of an intentionally vulnerable IIS / ASP.NET Framework target, for practising
detection of CVE-2026-142748 with `nemesiis_scanner.py`.

> **Authorized use only.** This builds a deliberately insecure web server. Run it on an isolated
> lab VM or host-only network. Never expose it to the internet or a production network. Only scan
> systems you own or are explicitly authorized to test.

## What's here

| Path | Purpose |
|---|---|
| `Setup-NemesIISLab.ps1` | Self-contained provisioning script (embeds every file it deploys) |
| `webroot/` | Reference copy of the files the script deploys to `C:\inetpub\wwwroot` |
| `tools/nemesiis_scanner.py` | The scanner (header-oracle only: no command execution capability) |

## Quick start

On the **Windows x64 target**, in an elevated PowerShell:

```powershell
Set-ExecutionPolicy -Scope Process Bypass -Force
.\Setup-NemesIISLab.ps1
```

Reboot if Windows asks. The script prints the target IP, the WinSxS component name and the exact
scanner command. From the **attacker VM**:

```bash
python3 tools/nemesiis_scanner.py http://<target-ip> \
  --winsxs-component <component printed by the script>
```

Expected result: `CONFIRMED_VULNERABLE`.

## Why `--winsxs-component` is needed

The carrier URL traverses to `C:\Windows\WinSxS\<component>\default.aspx`, an ASP.NET Web Admin
page that ships with .NET Framework 4.x. The folder name contains a version and hash that change
with each .NET servicing build, and it must match exactly. The scanner's embedded corpus does not
contain every build (it lacks `4.0.15805.0` for amd64, which the tested box has), so pass the name
the setup script prints, or use `--winsxs-list FILE`. Without it the scanner reports
`IN_SCOPE_UNCONFIRMED`, which is a corpus miss, not proof of a patched host.

## What the script configures

The lab only works because it is deliberately misconfigured:

| Gadget | Setting | Why |
|---|---|---|
| A | `<httpRuntime targetFramework="4.5">` | Legacy path handling; allows `...` multi-dot traversal |
| B | `<sessionState cookieless="UseUri"/>` | Enables `aspnet_filter.dll` cookieless `(X(A))` URL processing |
| C | `requestPathInvalidCharacters=""` | Lets injected characters through path validation |

Also: `compilation debug="false"` (must be false, or the injection fails with `BC30217`),
raised URL/query limits in IIS and HTTP.sys, `/admin/` returning 401, 64-bit Integrated
`DefaultAppPool` on .NET v4.0, a minimal `Default.aspx`, and a TCP 80 firewall rule.

## Tested on

- Windows 10 Enterprise Evaluation, build 19045, x64
- .NET Framework 4.8 (`clr.dll` 4.8.4515.0), `aspnet_filter.dll` 4.8.4084.0
- WinSxS: `amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15805.0_none_a7c09bda03ee02b8`

**Do not install cumulative updates before testing.** A patched host may not be vulnerable.
Other Windows builds may have a different WinSxS component or `aspnet_filter.dll` version and are
untested. An ARM64 build was tried earlier and the `...` traversal did not resolve there.

## Verifying the fingerprint

```
GET /                     -> 302, X-Powered-By: ASP.NET
GET /admin/               -> 401
GET /(X(A))/Default.aspx  -> 302
```

## Notes

- `tools/nemesiis_scanner.py` has `SMART`/`LS` written as `"\u201d"` / `"\u2028"` escapes.
  Pasting the literal characters can silently turn U+2028 into a plain space and break the payload.
- Don't add a `/Windows` virtual directory or put `<script runat="server">` / `<%= %>` in
  `Default.aspx`; both break the chain.
- `iisreset` can hang and leave W3SVC stopped; check `Get-Service W3SVC`.
