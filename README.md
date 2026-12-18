# phx-patcher

A small local Windows x64 utility for Discord Phoenix. Fetches an unmodified development build directly from Discord, checks its SHA-256 against the official manifest, and optionally enables the standalone Experiments settings page on supported builds.

Requires Node.js 24 or newer. No npm packages, admin privileges, account credentials, or hosted patching service.

## Usage

```powershell
git clone https://github.com/milindkumar1/phx-patcher.git
cd phx-patcher
node phx.mjs download
```

This creates a new `phoenix-<version>` directory, containing the untouched client. Use your authorized Discord account.

To inspect the executable or check whether the optional Experiments patch matches your build:

```powershell
node phx.mjs inspect ".\phoenix-<version>\DiscordDevelopment.exe"
node phx.mjs experiments ".\phoenix-<version>\DiscordDevelopment.exe"
```

The second command is a dry run. If it reports a unique entry, make a separate copy:

```powershell
node phx.mjs experiments ".\phoenix-<version>\DiscordDevelopment.exe" --apply ".\phoenix-<version>\DiscordExperiments.exe"
```

Replace the placeholder version with the folder name printed by the downloader. If the executable is named `Discord.exe`, use that name instead. The output executable may not launch if that build requires its original executable name or digital signature; the original stays intact.

## How it works

- Downloads from two allowlisted Discord HTTPS hosts. Rejects redirects, invalid manifest data, size mismatches and hashes that do not match.
- Extracts regular files only, rejecting traversal, duplicate names and unsafe Windows paths.
- Parses PE32+ sections, RIP-relative references and x64 unwind information.
- The optional local modification changes one four-byte settings jump-table entry, if the layout is recognized. It does not modify Phoenix account access or Nitro entitlement checks.

Inspired by [Vendicated/DiscordPhoenixPatcher](https://github.com/Vendicated/DiscordPhoenixPatcher), especially its desktop distribution and Experiments-menu approach. This project uses an independent Windows-only implementation and does not include the upstream Android code or its RPC token cache.

## Testing

```powershell
npm test
```

Tests use synthetic PE and tar fixtures, not a real Discord executable. Live compatibility has not been verified. If Discord changes its binary layout, the patch should fail rather than guess. Applying any binary change invalidates the original signature and may violate Discord's client modification rules; use the unmodified official app if you need a supported client.
