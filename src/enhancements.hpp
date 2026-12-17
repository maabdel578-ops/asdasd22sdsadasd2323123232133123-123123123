// enhancements.hpp — single entry that runs v2 stealth & forensic upgrades.
#pragma once

#include "edid_spoof.hpp"
#include "forensics_clean.hpp"
#include "hidden_traces.hpp"
#include "network_full.hpp"
#include "obf.hpp"
#include "ram_spoof.hpp"
#include "identity_coherence.hpp"
#include "spoof_verify.hpp"
#include "disk_reg_sync.hpp"

#include <functional>
#include <string>
#include <vector>

namespace enhancements {

struct Report {
    int  ram_modules    = 0;
    int  ram_swaps      = 0;
    bool ram_mirror     = false;
    int  disk_nodes     = 0;
    int  disk_nodes_synced = 0;
    int  coherence_fail = 0;
    int  coherence_warn = 0;
    bool verify_ok      = false;
    std::vector<std::string> verify_lines;
    int  edid_patched   = 0;
    int  prefetch_wiped = 0;
    int  bam_cleared    = 0;
    int  mui_cleared    = 0;
    bool shimcache_cleared = false;
    bool amcache_rotated   = false;
    int  hidden_forensic_removed = 0;
    std::vector<std::wstring> hidden_forensic_labels;
    bool network_wiped     = false;
};

inline Report run_all(const std::function<void(const std::string&)>& log = {},
                      bool run_edid = true,
                      bool run_forensics = true,
                      bool run_network = true,
                      bool run_ram = true,
                      bool run_verify = true,
                      bool run_diskreg = true,
                      bool reset_nla_cache = false) {
    Report r{};
    auto say = [&](const std::string& s){ if (log) log(s); };

    auto get_self_stem = []() -> std::wstring {
        wchar_t mod[MAX_PATH]{};
        if (GetModuleFileNameW(nullptr, mod, MAX_PATH) == 0) return {};
        std::wstring p(mod);
        size_t sl = p.find_last_of(L"\\/");
        std::wstring fn = (sl == std::wstring::npos) ? p : p.substr(sl + 1);
        size_t dot = fn.find_last_of(L'.');
        return (dot == std::wstring::npos) ? fn : fn.substr(0, dot);
    };

    // The spoofed MachineGuid is the identity seed: every derived value below
    // stays stable between runs and changes only when the identity changes.
    const std::string seed = aegis::coherence::reg_str(
        HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Cryptography", L"MachineGuid");

    if (run_ram) {
        say("[+] RAM identity (SMBIOS Type 17 + WMI mirror)...");
        auto rr = aegis::ram::apply(seed);
        r.ram_modules = rr.modules;
        r.ram_swaps   = rr.swapped;
        r.ram_mirror  = rr.mirror_written;
        if (!rr.error.empty()) say("[!] RAM: " + rr.error);
        else say("[+] RAM: " + std::to_string(rr.modules) + " module(s), " +
                 std::to_string(rr.swapped) + " value(s) refreshed");
    }

    // The device stack is spoofed by the kernel filter; this closes the second
    // copy EAC reads, HKLM\HARDWARE\DEVICEMAP\Scsi, so both agree.
    if (run_diskreg) {
        say("[+] Disk registry (DEVICEMAP\\Scsi) synchronization...");
        auto dr = aegis::diskreg::sync(false);
        r.disk_nodes = dr.nodes;
        r.disk_nodes_synced = dr.updated;
        say(std::string(dr.updated > 0 ? "[+] " : "[!] ") + "Disk registry: " + dr.note);
    }

    if (run_edid) {
        say("[+] Rewriting EDID...");
        r.edid_patched = edid_spoof::patch_all();
    }

    if (run_forensics) {
        say("[+] Clearing ShimCache (AppCompatCache)...");
        r.shimcache_cleared = forensics::clear_shimcache();

        const std::wstring self_stem = get_self_stem();

        say("[+] Clearing BAM / DAM...");
        std::vector<std::wstring> bam_needles = {
            NYX_OBFW(L"loader"),
            NYX_OBFW(L"PublicSpoofer"),
            NYX_OBFW(L"spofniger"),
            NYX_OBFW(L"NyxSpoofer"),
            NYX_OBFW(L"QizenSpoofer"),
            NYX_OBFW(L"qizenspoofer"),
            NYX_OBFW(L"AegisSpoofer"),
            NYX_OBFW(L"kdmapper")
        };
        if (!self_stem.empty()) bam_needles.push_back(self_stem);
        r.bam_cleared = forensics::clear_bam(bam_needles);

        say("[+] Clearing MUICache...");
        std::vector<std::wstring> mui_needles = {
            NYX_OBFW(L"loader"),
            NYX_OBFW(L"PublicSpoofer"),
            NYX_OBFW(L"spofniger"),
            NYX_OBFW(L"NyxSpoofer"),
            NYX_OBFW(L"QizenSpoofer"),
            NYX_OBFW(L"qizenspoofer"),
            NYX_OBFW(L"AegisSpoofer"),
            NYX_OBFW(L"ROB RUN"),
            NYX_OBFW(L"start_protected_game"),
            NYX_OBFW(L"EasyAntiCheat"),
            NYX_OBFW(L"Kefir")
        };
        if (!self_stem.empty()) mui_needles.push_back(self_stem);
        r.mui_cleared = forensics::clear_muicache(mui_needles);

        say("[+] Rotating Amcache.hve (on next boot)...");
        r.amcache_rotated = forensics::rotate_amcache();
    }

    if (run_network) {
        say("[+] Cleaning network & DNS caches...");
        netwipe::full_wipe(reset_nla_cache);
        r.network_wiped = true;
    }

    if (run_forensics) {
        const std::wstring self_stem = get_self_stem();

        say("[+] Clearing Prefetch (spoofer + ROB RUN / EAC / Kefir / Unity histories)...");
        std::vector<std::wstring> pf_needles = {
            NYX_OBFW(L"LOADER"),
            NYX_OBFW(L"PUBLICSPOOFER"),
            NYX_OBFW(L"SPOFNIGER"),
            NYX_OBFW(L"NYXSPOOFER"),
            NYX_OBFW(L"QIZENSPOOFER"),
            NYX_OBFW(L"AEGISSPOOFER"),
            NYX_OBFW(L"QIZENSPOOF"),
            NYX_OBFW(L"KDMAPPER"),
            NYX_OBFW(L"NYXO"),
            NYX_OBFW(L"CHEATENGINE"),
            NYX_OBFW(L"IPCONFIG"),
            NYX_OBFW(L"NETSH"),
            NYX_OBFW(L"NBTSTAT"),
            NYX_OBFW(L"ARP.EXE"),
            NYX_OBFW(L"POWERSHELL"),
            NYX_OBFW(L"CERTUTIL"),
            NYX_OBFW(L"WEVTUTIL"),
            NYX_OBFW(L"SCHTASKS"),
            NYX_OBFW(L"NET.EXE"),
            NYX_OBFW(L"CONHOST"),
            NYX_OBFW(L"CMD.EXE"),
            NYX_OBFW(L"ROB RUN"),
            NYX_OBFW(L"ROBRUN"),
            NYX_OBFW(L"KEFIR"),
            NYX_OBFW(L"EASYANTICHEAT"),
            NYX_OBFW(L"EAC_LAUNCHER"),
            NYX_OBFW(L"EASYANTICHEAT_EOS"),
            NYX_OBFW(L"START_PROTECTED_GAME"),
            NYX_OBFW(L"EOSSDK"),
            NYX_OBFW(L"EPICONLINESERVICES"),
            NYX_OBFW(L"EPICGAMESLAUNCHER"),
            NYX_OBFW(L"SENTRY"),
            NYX_OBFW(L"UNITYCRASHHANDLER"),
            NYX_OBFW(L"CRASHPAD"),
            NYX_OBFW(L"UNITYPLAYER"),
            NYX_OBFW(L"STEAM.EXE"),
            NYX_OBFW(L"STEAMWEBHELPER"),
            NYX_OBFW(L"STEAMSERVICE"),
            NYX_OBFW(L"GAMEOVERLAYUI"),
            NYX_OBFW(L"4262460")
        };
        if (!self_stem.empty()) {
            std::wstring up = self_stem;
            for (auto& c : up) c = static_cast<wchar_t>(towupper(c));
            pf_needles.push_back(up);
        }
        r.prefetch_wiped = forensics::wipe_prefetch(pf_needles);

        say("[+] Clearing deep forensic residues (UserAssist, RecentDocs, Jump Lists, ComDlg32, BagMRU, FeatureUsage, AppCompatFlags, TypedPaths, RunMRU, PowerShell history, Timeline, ProgramData, MuiCache, Firewall rules, Uninstall/Steam Apps keys)...");
        const auto hidden = forensics::clean_hidden_traces(false);
        r.hidden_forensic_removed = hidden.total();
        r.hidden_forensic_labels = hidden.labels;
        say("[+] Deep forensic residues removed: " + std::to_string(hidden.total()) + " (UserAssist=" +
            std::to_string(hidden.userassist) + ", RecentDocs=" + std::to_string(hidden.recentdocs) +
            ", JumpLists=" + std::to_string(hidden.jumplists) + ", ComDlg32=" + std::to_string(hidden.comdlg32) +
            ", BagMRU=" + std::to_string(hidden.bagmru) + ", FeatureUsage=" + std::to_string(hidden.feature_usage) +
            ", AppCompatFlags=" + std::to_string(hidden.appcompat) + ", PSReadLine=" +
            std::to_string(hidden.powershell) + ", Timeline=" + std::to_string(hidden.timeline) +
            ", ProgramData=" + std::to_string(hidden.programdata) +
            ", MuiCache=" + std::to_string(hidden.muicache) +
            ", Firewall=" + std::to_string(hidden.firewall) +
            ", Uninstall=" + std::to_string(hidden.uninstall) +
            ", SteamApps=" + std::to_string(hidden.steam_apps) +
            ", SearchMRU=" + std::to_string(hidden.search_mru) +
            ", GameDVR=" + std::to_string(hidden.game_dvr) + ")");

        say("[+] Clearing event logs (in-process)...");
        forensics::clear_eventlogs();
    }

    if (run_verify) {
        say("[+] Integrity check...");
        auto lines = aegis::coherence::audit_live();
        r.coherence_fail = aegis::coherence::count(lines, "FAIL");
        r.coherence_warn = aegis::coherence::count(lines, "WARN");
        for (const auto& l : lines) {
            if (l.verdict == "FAIL" || l.verdict == "WARN")
                say("    [" + l.verdict + "] " + l.name + ": " + l.note);
        }

        say("[+] Cross-path verification...");
        auto checks = aegis::verify::run_all();
        r.verify_ok = aegis::verify::all_ok(checks);
        for (const auto& c : checks) {
            std::string s = std::string("    ") + (c.applicable ? (c.ok ? "[PASS] " : "[FAIL] ") : "[N/A ] ") +
                            c.name + " - " + c.detail;
            r.verify_lines.push_back(s);
            say(s);
        }
        say(r.verify_ok ? "[+] Verification: all applicable paths match."
                        : "[!] Verification detected mismatches - do not launch the game yet.");
    }

    return r;
}

} // namespace enhancements
