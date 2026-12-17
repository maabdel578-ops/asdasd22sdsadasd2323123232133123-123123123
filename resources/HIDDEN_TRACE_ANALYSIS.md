# Hidden ROB RUN / EAC / Kefir Trace Analysis

This document maps the less obvious traces left by Rob Run (Kefir, Unity,
EasyAntiCheat_EOS, Epic Online Services) and states what QizenSpoofer now
cleans and audits. It complements `ROB_RUN_MASTER_PLAN.md` and
`EAC_Complete_Spoofing_Guide.md`.

## Already covered before this pass

- `AppData\LocalLow\Kefir`, `AppData\LocalLow\Unity`, `AppData\LocalLow\Temp`
- `HKCU\Software\Kefir`, `HKCU\Software\Unity`, `HKCU\Software\Unity Technologies`
- `AppData\Roaming\EasyAntiCheat`, `AppData\Local\EasyAntiCheat*`
- `AppData\Local\Temp\Kefir`, EAC/EOS service trees, TPM EAC quote key
- Prefetch, BAM/DAM, MUICache, ShimCache, Amcache rotation, USN journal
- Steam `userdata\<id>\4262460`, `config\config.vdf`, loginusers, ssfn files

## Hidden traces found in research and on a live install

### 1. EAC cached module / launcher logs (account-linked hashes in path)

`%APPDATA%\EasyAntiCheat\<productId>\<deploymentId>\`

- `anticheatlauncher.log` (session timestamps, endpoints)
- `easyanticheat_x64.eac` (cached module, tens of MB)
- `easyanticheat_x64.eac.metadata`

`<productId>` and `<deploymentId>` match the values under
`HKLM\SOFTWARE\WOW6432Node\EasyAntiCheat_EOS\ErrRpt_LastInitProductId`
and `ErrRpt_LastInitDeploymentId`. The folder path itself is a stable
machine/game fingerprint across sessions.

### 2. ProgramData and machine-level EAC folders

- `%PROGRAMDATA%\EasyAntiCheat`
- `%PROGRAMDATA%\EasyAntiCheat_EOS`
- `%PROGRAMDATA%\Epic\EasyAntiCheat`
- `%PROGRAMDATA%\Epic\EpicGamesLauncher\Data\Logs`
- `C:\Windows\System32\config\systemprofile\AppData\Roaming\EasyAntiCheat`
- `C:\Windows\SysWOW64\config\systemprofile\AppData\Roaming\EasyAntiCheat`
- `C:\Windows\ServiceProfiles\LocalService\AppData\Roaming\EasyAntiCheat`
- `C:\Windows\ServiceProfiles\NetworkService\AppData\Roaming\EasyAntiCheat`

The `systemprofile` EAC paths are written by the service/game launch path and
are easy to miss because they sit under `config\systemprofile` instead of a
normal user profile.

### 3. EAC registry state beyond the service key

- `HKLM\SOFTWARE\WOW6432Node\EasyAntiCheat_EOS\ErrRpt_LastInit*`
- `HKLM\SYSTEM\CurrentControlSet\Services\EasyAntiCheat_EOS\Attestation\QuoteKeyStatus`
  and `QuoteKeyStatusCode`
- `HKLM\SYSTEM\CurrentControlSet\Services\Tpm\PlatformQuoteKeys\EacQuoteKey`
- `HKLM\SOFTWARE\Microsoft\SystemCertificates\EasyAntiCheat*` and the
  `WOW6432Node` mirror
- `HKLM\SOFTWARE\EasyAntiCheat*`, `HKLM\SOFTWARE\Epic*` vendor trees

### 4. Explorer / shell forensic history

- `UserAssist` — values are ROT13 names of executed programs under
  `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\<guid>\Count`.
  UserAssist is one of the few places that survives reboots and records the
  game/launcher crash handlers.
- `RecentDocs` — MRU lists under
  `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs`
  (including extension subkeys).
- `ComDlg32` — `OpenSavePidlMRU` / `LastVisitedPidlMRU` binary PIDLs.
- `BagMRU` — Explorer folder view history under `Shell\BagMRU`,
  `ShellNoRoam\BagMRU`, and `Classes\Local Settings\...\Shell\BagMRU`.
- `FeatureUsage` — Explorer/UWP usage counters under
  `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage`.
- `AppCompatFlags` — per-user `Compatibility Assistant\Store` and `Layers`.
- `TypedPaths` and `RunMRU` — typed folder paths and Run-dialog history.
- `%APPDATA%\Microsoft\Windows\Recent\*.lnk` — shortcut target strings.
- `%APPDATA%\Microsoft\Windows\Recent\AutomaticDestinations\*` and
  `CustomDestinations\*` — Jump List containers holding target paths.
- `%APPDATA%\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt`
  — commands referencing the game, EAC, Kefir or the spoofer.
- `%LOCALAPPDATA%\ConnectedDevicesPlatform\*\ActivitiesCache.db*` —
  Windows Timeline activity cache.

### 5. Crash and telemetry paths already adjacent

- `AppData\Local\CrashDumps`, WER archive/queue under ProgramData
- `AppData\LocalLow\Kefir\ROB RUN\Sentry\*` and `.sentry-native`
  (installation UUID, crashpad breadcrumb/event files)
- `Sentry\*.session`, `settings\settings_steam_4262460_<steamid64>.dat`,
  `player_prefs\player_prefs_steam_4262460_<steamid64>.dat` — the SteamID64
  embedded in the names ties the local data to the old account; the whole
  `LocalLow\Kefir` tree is purged rather than pre-seeded.
- Steam Cloud (`steam_autocloud.vdf` / cloud copies) — removing local files
  without disabling cloud restore brings them back on next launch.

### 6. Revo Uninstaller "Advanced Mode" leftovers (from killywilly's screenshots)

Revo's scan after uninstalling ROB RUN lists three groups that the normal
Steam uninstall leaves behind:

- **MuiCache entries** under `HKCU\Software\Classes\Local Settings\Software\
  Microsoft\Windows\Shell\MuiCache`: `...\ROB RUN.exe.FriendlyAppName`,
  `...\start_protected_game.exe.FriendlyAppName` (plus `.ApplicationCompany`
  values like `Epic Games, Inc.` / `Easy Anti-Cheat Bootstrapper (EOS)`).
  Present in every `<SID>_Classes` hive, not only HKCU.
- **`HKCU\Software\Valve\Steam\Apps\4262460\Name`** and the game's
  Unity PlayerPrefs under `HKCU\Software\Kefir\ROB RUN` (Screenmanager
  resolution/window keys, `unity.player_session_count_*`,
  `unity.player_sessionid_*`, `unity.connect.installation_id_*`,
  `unity.connect.mega_session_id_*`, `unity.connect.session_id_*`,
  `UnitySelectMonitor_*`) — also under `HKCU\Software\Valve\Steam\Apps` in
  other loaded hives.
- **`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Steam App
  4262460`** with `DisplayIcon` pointing at
  `Steam\steam\games\<sha1>.ico`, `DisplayName=ROB RUN`,
  `InstallLocation`, `Publisher=Kefir`, `UninstallString`.
- **Windows Firewall rules** under `HKLM\SYSTEM\CurrentControlSet\Services\
  SharedAccess\Parameters\FirewallPolicy\FirewallRules` whose `App=` value
  names `ROB RUN.exe`, `start_protected_game.exe` or `EasyAntiCheat` (4
  rules on the scanned machine: TCP/UDP In for ROB RUN.exe, TCP/UDP In for
  start_protected_game.exe).

Revo also lists the whole `d:\steam\steamapps\common\Rob Run` folder
(25 folders, 486 files, 5.26 GB) as "leftover" because the app was removed.
Those are the game's own assets (`.bundle`, `GameAssembly.dll`,
`UnityPlayer.dll`, `ROB RUN_Data\...`), not per-session junk. Keeping them
is what avoids a slow re-download. The actual small residue in the game
folder is `robrun_runtime.txt` (written by RobRunESP offset scanner; holds
module/class/pointer offsets keyed to the running game build) and occasional
`*.log` / `*.dmp` / `*.tmp` next to the exe or under `ROB RUN_Data`.

## What was added to QizenSpoofer

- `src/hidden_traces.hpp`: scan-only (dry-run) and clean mode for the
  per-user Explorer/shell artifacts, UserAssist (ROT13), Recent links,
  Jump Lists, PSReadLine lines, Timeline cache and ProgramData EAC/Epic
  directories. All per-user hives are read under `HKEY_USERS`, bounded by
  depth/value/file caps, and only matching entries are removed.
- `vendor/fav/usermode/traces.cpp`: new TraceTargets for EAC ProgramData,
  Epic launcher logs, Local EAC dirs, and systemprofile EAC logs; the
  `CleanRobRunTraces` pass also calls the deep forensic cleaner.
- `src/cleaner_parity.hpp`: ProgramData EAC/Epic dirs, systemprofile EAC
  dirs, EAC SystemCertificates registry trees, and the deep forensic sweep
  are part of `run_deep_cleaner_parity`; counts and labels are reported.
- `src/enhancements.hpp`: Prefetch needles now include ROB RUN, Kefir,
  EasyAntiCheat, start_protected_game, EOS, Sentry, UnityCrashHandler,
  crashpad, UnityPlayer and the Steam app id; the deep forensic sweep is
  logged, and remaining Turkish log lines were converted to English.
- `src/spoofer.cpp` (Leak Scanner): new `Deep Forensic Leftovers` row.
  Entries present while the Steam/game session runs are `INFO`; after the
  session closes they are `LEAK`, consistent with the honest classification
  policy. `BULUNDU` was changed to `FOUND`.
- Revo-parity additions in `hidden_traces.hpp`: MuiCache value sweep across
  HKCU and all `<SID>_Classes` hives, Windows Firewall rules under
  SharedAccess (all profiles), Uninstall `Steam App 4262460` in HKLM 64/32
  and HKCU, and `HKCU\Software\Valve\Steam\Apps\4262460`.
- `traces.cpp` `CleanRobRunTraces`: game-install folder residue cleanup —
  removes `robrun_runtime.txt`, `Player.log`, `output_log.txt`,
  `boot.config.bak`, `RuntimeInitializeOnLoads.json.bak`, and wildcard
  `*.log` / `*.dmp` / `*.tmp` in the install root, `ROB RUN_Data` and
  `EasyAntiCheat` without touching `.bundle`, `.dll`, `.exe` or other
  Steam-managed assets, so the 5+ GB game does not need re-downloading.

## Notes

- Run the cleaner with Steam and the game closed, then reboot or run Full
  Spoof before logging in with a new account. Prefetch/UserAssist/PSReadLine
  are rewritten by the next launch; Steam Cloud will restore deleted saves
  unless cloud sync is paused.
- EAC's `TPM` quote key and `Attestation` keys are handled separately by
  `TpmEvictEacKey` in the Deep Clean / Full Spoof profile options.
- No guarantee of a successful unban is implied; this removes local traces
  while the hardware spoof handles the live identifiers.
