# phx-patcher
## Usage

```powershell
git clone https://github.com/milindkumar1/phx-patcher.git
cd phx-patcher
node phx.mjs download
```

This creates a new `phoenix-<version>` directory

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

