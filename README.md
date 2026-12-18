# phx-patcher

Downloads the official Windows x64 Discord Phoenix build and applies the access-gate and Experiments patches.

Requires [Node.js 22 or newer](https://nodejs.org/).

```powershell
git clone https://github.com/milindkumar1/phx-patcher.git
cd phx-patcher
node phx.mjs download
```

When it finishes, run the command printed by the patcher.

The generated client has a modified digital signature. Discord updates can change the native layout; unsupported builds stop without producing a client. This does not grant Nitro or other server-side entitlements.

