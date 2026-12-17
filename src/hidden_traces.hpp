// hidden_traces.hpp — deep Windows forensic residues that point at
// ROB RUN / Kefir / EasyAntiCheat / Epic. These are the second layer after
// the obvious AppData and registry folders: Explorer MRU caches, UserAssist
// (ROT13), Recent shortcuts, Jump Lists, AppCompatFlags, bag MRU, PowerShell
// history lines, Windows Timeline cache and ProgramData EAC leftovers.
//
// Scan mode (dry_run=true) only counts what is present without touching
// anything, so the Leak Scanner can show an honest status. Clean mode
// (dry_run=false) removes only entries that match the needle set.
//
// Every per-user hive is read under HKEY_USERS so an elevated admin process
// covers the player's profile too, not just the admin's HKCU.
#pragma once

#include <Windows.h>
#include <shlobj.h>
#include <winsvc.h>

#include <algorithm>
#include <cctype>
#include <cstring>
#include <filesystem>
#include <string>
#include <vector>

namespace forensics
{
    struct HiddenTraceReport
    {
        int userassist = 0;
        int recentdocs = 0;
        int jumplists = 0;
        int comdlg32 = 0;
        int bagmru = 0;
        int feature_usage = 0;
        int appcompat = 0;
        int typed_paths = 0;
        int run_mru = 0;
        int recent_links = 0;
        int jump_files = 0;
        int powershell = 0;
        int timeline = 0;
        int programdata = 0;
        int muicache = 0;
        int firewall = 0;
        int uninstall = 0;
        int steam_apps = 0;
        int search_mru = 0;
        int game_dvr = 0;
        std::vector<std::wstring> labels;

        int total() const
        {
            return userassist + recentdocs + jumplists + comdlg32 + bagmru +
                   feature_usage + appcompat + typed_paths + run_mru +
                   recent_links + jump_files + powershell + timeline + programdata +
                   muicache + firewall + uninstall + steam_apps + search_mru + game_dvr;
        }

        void note(const std::wstring& label)
        {
            if (labels.size() < 24)
                labels.push_back(label);
        }
    };

    namespace hidden_detail
    {
        inline std::wstring upper_w(std::wstring s)
        {
            for (auto& c : s) c = static_cast<wchar_t>(towupper(c));
            return s;
        }

        inline std::wstring lower_w(std::wstring s)
        {
            for (auto& c : s) c = static_cast<wchar_t>(towlower(c));
            return s;
        }

        inline std::wstring rot13_w(std::wstring s)
        {
            for (auto& c : s)
            {
                if (c >= L'A' && c <= L'Z') c = static_cast<wchar_t>(L'A' + (c - L'A' + 13) % 26);
                else if (c >= L'a' && c <= L'z') c = static_cast<wchar_t>(L'a' + (c - L'a' + 13) % 26);
            }
            return s;
        }

        inline bool wide_matches(const std::wstring& text)
        {
            if (text.empty()) return false;
            const std::wstring up = upper_w(text);
            static const wchar_t* kNeedles[] = {
                L"ROB RUN", L"ROB_RUN", L"ROBRUN", L"KEFIR",
                L"EASYANTICHEAT", L"EASYANTICHEAT_EOS", L"EAC_LAUNCHER",
                L"START_PROTECTED_GAME", L"EOSSDK", L"EPICONLINESERVICES",
                L"EPICGAMESLAUNCHER", L"EOSOVERLAYRENDERER", L"UNITYCRASHHANDLER",
                L"UNITYPLAYER", L"CRASHPAD", L"SENTRY", L"4262460"
            };
            for (const wchar_t* n : kNeedles)
            {
                if (up.find(n) != std::wstring::npos)
                    return true;
            }
            return false;
        }

        inline const std::vector<std::string>& ascii_needles()
        {
            static const std::vector<std::string> kNeedles = {
                "rob run", "rob_run", "robrun", "kefir",
                "easyanticheat", "easyanticheat_eos", "eac_launcher",
                "start_protected_game", "eossdk", "epiconlineservices",
                "epicgameslauncher", "eosoverlayrenderer", "unitycrashhandler",
                "unityplayer", "crashpad", "sentry", "4262460"
            };
            return kNeedles;
        }

        inline bool blob_matches(const BYTE* data, DWORD size)
        {
            if (!data || size == 0 || size > 16u * 1024u * 1024u)
                return false;
            std::string ascii(size, '\0');
            for (DWORD i = 0; i < size; ++i)
                ascii[i] = static_cast<char>(tolower(static_cast<unsigned char>(data[i])));
            for (const auto& n : ascii_needles())
            {
                if (ascii.find(n) != std::string::npos)
                    return true;
            }
            std::string utf16;
            utf16.reserve(size / 2 + 1);
            for (DWORD i = 0; i + 1 < size; i += 2)
            {
                if (data[i + 1] == 0)
                    utf16.push_back(static_cast<char>(tolower(static_cast<unsigned char>(data[i]))));
                else
                    utf16.push_back('\0');
            }
            for (const auto& n : ascii_needles())
            {
                if (utf16.find(n) != std::string::npos)
                    return true;
            }
            return false;
        }

        inline bool read_value_bytes(HKEY hk, LPCWSTR name, DWORD& type, std::vector<BYTE>& out)
        {
            DWORD size = 0;
            type = 0;
            LSTATUS st = RegQueryValueExW(hk, name, nullptr, &type, nullptr, &size);
            if (st != ERROR_SUCCESS || size == 0 || size > 16u * 1024u * 1024u)
                return false;
            out.resize(size);
            st = RegQueryValueExW(hk, name, nullptr, &type, out.data(), &size);
            if (st != ERROR_SUCCESS)
                return false;
            out.resize(size);
            return true;
        }

        inline bool value_matches(LPCWSTR name, DWORD type, const std::vector<BYTE>& data)
        {
            if (wide_matches(name))
                return true;
            if (type == REG_SZ || type == REG_EXPAND_SZ || type == REG_MULTI_SZ)
            {
                if (data.size() >= 2)
                {
                    const wchar_t* w = reinterpret_cast<const wchar_t*>(data.data());
                    const size_t count = data.size() / 2;
                    size_t start = 0;
                    for (size_t i = 0; i <= count; ++i)
                    {
                        if (i == count || w[i] == L'\0')
                        {
                            if (i > start)
                            {
                                const std::wstring s(w + start, i - start);
                                if (wide_matches(s))
                                    return true;
                            }
                            start = i + 1;
                        }
                    }
                }
            }
            return blob_matches(data.data(), static_cast<DWORD>(data.size()));
        }

        struct UserHive
        {
            std::wstring sid;
            std::wstring profile;
        };

        // Loaded real-user hives plus their profile folder. Bounded to 16.
        inline std::vector<UserHive> real_user_hives()
        {
            std::vector<UserHive> out;
            for (DWORD i = 0; i < 64; ++i)
            {
                wchar_t sid[256]{};
                DWORD len = 256;
                if (RegEnumKeyExW(HKEY_USERS, i, sid, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS)
                    break;
                std::wstring s(sid, len);
                if (s.ends_with(L"_Classes")) continue;
                if (s.rfind(L"S-1-5-21-", 0) != 0 && s.rfind(L"S-1-12-1-", 0) != 0)
                    continue;
                out.push_back({ s, {} });
                if (out.size() >= 16) break;
            }

            HKEY pl = nullptr;
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                    L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList",
                    0, KEY_READ | KEY_ENUMERATE_SUB_KEYS | KEY_WOW64_64KEY, &pl) == ERROR_SUCCESS)
            {
                for (DWORD i = 0; i < 128; ++i)
                {
                    wchar_t sid[256]{};
                    DWORD len = 256;
                    if (RegEnumKeyExW(pl, i, sid, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS)
                        break;
                    std::wstring s(sid, len);
                    HKEY sk = nullptr;
                    if (RegOpenKeyExW(pl, s.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &sk) != ERROR_SUCCESS)
                        continue;
                    wchar_t pbuf[1024]{};
                    DWORD psz = sizeof(pbuf);
                    DWORD type = 0;
                    if (RegQueryValueExW(sk, L"ProfileImagePath", nullptr, &type,
                            reinterpret_cast<LPBYTE>(pbuf), &psz) == ERROR_SUCCESS &&
                        (type == REG_SZ || type == REG_EXPAND_SZ))
                    {
                        std::wstring p(pbuf);
                        if (type == REG_EXPAND_SZ)
                        {
                            wchar_t expanded[1024]{};
                            if (ExpandEnvironmentStringsW(p.c_str(), expanded, 1024) > 0)
                                p = expanded;
                        }
                        while (!p.empty() && (p.back() == L'\\' || p.back() == L'/'))
                            p.pop_back();
                        if (GetFileAttributesW(p.c_str()) != INVALID_FILE_ATTRIBUTES)
                        {
                            for (auto& uh : out)
                            {
                                if (_wcsicmp(uh.sid.c_str(), s.c_str()) == 0)
                                {
                                    uh.profile = p;
                                    break;
                                }
                            }
                        }
                    }
                    RegCloseKey(sk);
                }
                RegCloseKey(pl);
            }

            if (out.empty())
            {
                wchar_t up[MAX_PATH]{};
                if (GetEnvironmentVariableW(L"USERPROFILE", up, MAX_PATH) > 0)
                    out.push_back({ L"__HKCU__", up });
            }
            return out;
        }

        // Walks a registry key up to max_depth and removes/counts values that
        // mention the game or anti-cheat. Caps keep a hostile tree bounded.
        inline void scrub_key(HKEY root, const std::wstring& sub, int max_depth,
                              int max_values, bool dry_run, int& counter,
                              const std::wstring& label, HiddenTraceReport& rep,
                              int depth, int& budget)
        {
            if (depth > max_depth || max_values <= 0 || budget <= 0)
                return;
            HKEY hk = nullptr;
            if (RegOpenKeyExW(root, sub.c_str(), 0,
                    KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS)
                return;

            int seen = 0;
            for (DWORD idx = 0; idx < 200000 && seen < max_values && budget > 0; ++idx)
            {
                --budget;
                std::vector<wchar_t> name(1024);
                DWORD nlen = static_cast<DWORD>(name.size());
                DWORD type = 0;
                LSTATUS st = RegEnumValueW(hk, idx, name.data(), &nlen, nullptr, &type, nullptr, nullptr);
                if (st == ERROR_MORE_DATA)
                {
                    name.resize(32768);
                    nlen = static_cast<DWORD>(name.size());
                    st = RegEnumValueW(hk, idx, name.data(), &nlen, nullptr, &type, nullptr, nullptr);
                }
                if (st == ERROR_NO_MORE_ITEMS)
                    break;
                if (st != ERROR_SUCCESS)
                    continue;
                ++seen;
                std::vector<BYTE> data;
                if (!read_value_bytes(hk, name.data(), type, data))
                    continue;
                if (!value_matches(name.data(), type, data))
                    continue;
                const std::wstring wname(name.data(), nlen);
                if (dry_run)
                {
                    ++counter;
                    rep.note(label + L": " + wname);
                }
                else if (RegDeleteValueW(hk, name.data()) == ERROR_SUCCESS)
                {
                    ++counter;
                    if (counter <= 3)
                        rep.note(label + L": " + wname);
                }
                else
                {
                    --idx; // failed delete: avoid skipping the shifted entry
                }
            }
            RegCloseKey(hk);

            if (depth == max_depth)
                return;
            std::vector<std::wstring> children;
            HKEY en = nullptr;
            if (RegOpenKeyExW(root, sub.c_str(), 0,
                    KEY_ENUMERATE_SUB_KEYS | KEY_WOW64_64KEY, &en) == ERROR_SUCCESS)
            {
                for (DWORD i = 0; i < 4096; ++i)
                {
                    wchar_t cname[512]{};
                    DWORD clen = 512;
                    if (RegEnumKeyExW(en, i, cname, &clen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS)
                        break;
                    children.emplace_back(cname, clen);
                }
                RegCloseKey(en);
            }
            for (const auto& child : children)
                scrub_key(root, sub + L"\\" + child, max_depth, max_values,
                          dry_run, counter, label, rep, depth + 1, budget);
        }

        // Per-user value sweep across every loaded real-user hive. A single
        // value budget bounds the whole scan so a hostile MRU tree cannot
        // stall the Leak Scanner.
        inline bool is_real_sid(const std::wstring& sid)
        {
            return sid.rfind(L"S-1-5-21-", 0) == 0 || sid.rfind(L"S-1-12-1-", 0) == 0;
        }

        inline std::vector<std::wstring> hku_subkeys()
        {
            std::vector<std::wstring> out;
            for (DWORD i = 0; i < 256; ++i)
            {
                wchar_t sid[256]{};
                DWORD len = 256;
                if (RegEnumKeyExW(HKEY_USERS, i, sid, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS)
                    break;
                out.emplace_back(sid, len);
            }
            return out;
        }

        // Enumerate values of one key; `match` decides. Delete when !dry_run.
        template <typename MatchFn>
        inline int sweep_values(HKEY root, const std::wstring& path, bool dry_run,
                                int max_values, const std::wstring& label,
                                HiddenTraceReport& rep, int& counter, MatchFn match)
        {
            HKEY hk = nullptr;
            if (RegOpenKeyExW(root, path.c_str(), 0,
                    KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS)
                return 0;
            int seen = 0;
            for (DWORD idx = 0; idx < 200000 && seen < max_values; ++idx)
            {
                std::vector<wchar_t> name(1024);
                DWORD nlen = static_cast<DWORD>(name.size());
                DWORD type = 0;
                LSTATUS st = RegEnumValueW(hk, idx, name.data(), &nlen, nullptr, &type, nullptr, nullptr);
                if (st == ERROR_MORE_DATA)
                {
                    name.resize(32768);
                    nlen = static_cast<DWORD>(name.size());
                    st = RegEnumValueW(hk, idx, name.data(), &nlen, nullptr, &type, nullptr, nullptr);
                }
                if (st == ERROR_NO_MORE_ITEMS)
                    break;
                if (st != ERROR_SUCCESS)
                    continue;
                ++seen;
                std::vector<BYTE> data;
                if (!read_value_bytes(hk, name.data(), type, data))
                    continue;
                if (!match(static_cast<LPCWSTR>(name.data()), type, data))
                    continue;
                const std::wstring wname(name.data(), nlen);
                if (dry_run)
                {
                    ++counter;
                    rep.note(label + L": " + wname);
                }
                else if (RegDeleteValueW(hk, name.data()) == ERROR_SUCCESS)
                {
                    ++counter;
                    if (counter <= 3)
                        rep.note(label + L": " + wname);
                }
                else
                {
                    --idx;
                }
            }
            RegCloseKey(hk);
            return seen;
        }

        inline void scrub_users_key(const std::wstring& rel_sub, int max_depth,
                                    int max_values, const std::wstring& label,
                                    bool dry_run, int& counter, HiddenTraceReport& rep)
        {
            int budget = max_values;
            for (const auto& uh : real_user_hives())
            {
                if (budget <= 0) break;
                if (uh.sid == L"__HKCU__")
                    scrub_key(HKEY_CURRENT_USER, rel_sub, max_depth, budget,
                              dry_run, counter, label, rep, 0, budget);
                else
                    scrub_key(HKEY_USERS, uh.sid + L"\\" + rel_sub, max_depth, budget,
                              dry_run, counter, label, rep, 0, budget);
            }
        }

        inline void scrub_userassist_one(HKEY root, const std::wstring& prefix,
                                         bool dry_run, HiddenTraceReport& rep)
        {
            const std::wstring base =
                prefix + L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist";
            HKEY hk = nullptr;
            if (RegOpenKeyExW(root, base.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS)
                return;
            std::vector<std::wstring> guids;
            for (DWORD i = 0; i < 256; ++i)
            {
                wchar_t g[128]{};
                DWORD glen = 128;
                if (RegEnumKeyExW(hk, i, g, &glen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS)
                    break;
                guids.emplace_back(g, glen);
            }
            RegCloseKey(hk);

            for (const auto& guid : guids)
            {
                const std::wstring count_key = base + L"\\" + guid + L"\\Count";
                HKEY ck = nullptr;
                if (RegOpenKeyExW(root, count_key.c_str(), 0,
                        KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY, &ck) != ERROR_SUCCESS)
                    continue;
                for (DWORD idx = 0; idx < 8192; ++idx)
                {
                    std::vector<wchar_t> name(1024);
                    DWORD nlen = static_cast<DWORD>(name.size());
                    DWORD type = 0;
                    LSTATUS st = RegEnumValueW(ck, idx, name.data(), &nlen, nullptr, &type, nullptr, nullptr);
                    if (st == ERROR_MORE_DATA)
                    {
                        name.resize(32768);
                        nlen = static_cast<DWORD>(name.size());
                        st = RegEnumValueW(ck, idx, name.data(), &nlen, nullptr, &type, nullptr, nullptr);
                    }
                    if (st == ERROR_NO_MORE_ITEMS)
                        break;
                    if (st != ERROR_SUCCESS)
                        continue;
                    const std::wstring wname(name.data(), nlen);
                    if (!wide_matches(rot13_w(wname)))
                        continue;
                    if (dry_run)
                    {
                        ++rep.userassist;
                        rep.note(L"UserAssist: " + rot13_w(wname));
                    }
                    else if (RegDeleteValueW(ck, name.data()) == ERROR_SUCCESS)
                    {
                        ++rep.userassist;
                        if (rep.userassist <= 3)
                            rep.note(L"UserAssist: " + rot13_w(wname));
                    }
                    else
                    {
                        --idx;
                    }
                }
                RegCloseKey(ck);
            }
        }

        inline void scrub_userassist(bool dry_run, HiddenTraceReport& rep)
        {
            for (const auto& uh : real_user_hives())
            {
                if (uh.sid == L"__HKCU__")
                    scrub_userassist_one(HKEY_CURRENT_USER, L"", dry_run, rep);
                else
                    scrub_userassist_one(HKEY_USERS, uh.sid + L"\\", dry_run, rep);
            }
        }

        inline std::vector<std::wstring> find_all(const std::wstring& dir, const wchar_t* mask,
                                             DWORD want_attrs, DWORD reject_attrs, int cap)
        {
            std::vector<std::wstring> out;
            WIN32_FIND_DATAW fd{};
            HANDLE h = FindFirstFileW((dir + L"\\" + mask).c_str(), &fd);
            if (h == INVALID_HANDLE_VALUE)
                return out;
            do
            {
                if (out.size() >= static_cast<size_t>(cap)) break;
                if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
                if ((fd.dwFileAttributes & want_attrs) != want_attrs) continue;
                if (reject_attrs && (fd.dwFileAttributes & reject_attrs)) continue;
                out.push_back(dir + L"\\" + fd.cFileName);
            } while (FindNextFileW(h, &fd));
            FindClose(h);
            return out;
        }

        inline bool file_contains_needles(const std::wstring& full, LONGLONG max_bytes,
                                          DWORD share = FILE_SHARE_READ | FILE_SHARE_WRITE)
        {
            HANDLE f = CreateFileW(full.c_str(), GENERIC_READ, share | FILE_SHARE_DELETE,
                nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (f == INVALID_HANDLE_VALUE) return false;
            bool hit = false;
            LARGE_INTEGER sz{};
            if (GetFileSizeEx(f, &sz) && sz.QuadPart > 0 && sz.QuadPart <= max_bytes)
            {
                std::vector<BYTE> buf(static_cast<size_t>(sz.QuadPart));
                DWORD read = 0;
                if (ReadFile(f, buf.data(), static_cast<DWORD>(buf.size()), &read, nullptr))
                    hit = blob_matches(buf.data(), read);
            }
            CloseHandle(f);
            return hit;
        }

        inline std::vector<std::wstring> profile_dirs()
        {
            std::vector<std::wstring> dirs;
            for (const auto& uh : real_user_hives())
            {
                if (uh.profile.empty()) continue;
                bool dup = false;
                for (const auto& d : dirs)
                    if (_wcsicmp(d.c_str(), uh.profile.c_str()) == 0) { dup = true; break; }
                if (!dup) dirs.push_back(uh.profile);
            }
            if (dirs.empty())
            {
                wchar_t up[MAX_PATH]{};
                if (GetEnvironmentVariableW(L"USERPROFILE", up, MAX_PATH) > 0)
                    dirs.emplace_back(up);
            }
            return dirs;
        }

        inline void scrub_recent_links(bool dry_run, HiddenTraceReport& rep)
        {
            for (const auto& prof : profile_dirs())
            {
                const std::wstring dir = prof + L"\\AppData\\Roaming\\Microsoft\\Windows\\Recent";
                for (const auto& full : find_all(dir, L"*", 0, FILE_ATTRIBUTE_DIRECTORY, 2000))
                {
                    const std::wstring name = full.substr(full.find_last_of(L'\\') + 1);
                    bool match = wide_matches(name);
                    if (!match && upper_w(name).ends_with(L".LNK"))
                        match = file_contains_needles(full, 4 * 1024 * 1024);
                    if (!match) continue;
                    if (dry_run)
                    {
                        ++rep.recent_links;
                        rep.note(L"Recent: " + name);
                    }
                    else if (DeleteFileW(full.c_str()))
                    {
                        ++rep.recent_links;
                        if (rep.recent_links <= 3)
                            rep.note(L"Recent: " + name);
                    }
                }
            }
        }

        inline void scrub_jump_files(bool dry_run, HiddenTraceReport& rep)
        {
            for (const auto& prof : profile_dirs())
            {
                const std::wstring base = prof + L"\\AppData\\Roaming\\Microsoft\\Windows\\Recent";
                static const wchar_t* kSubs[] = { L"AutomaticDestinations", L"CustomDestinations" };
                for (const wchar_t* sub : kSubs)
                {
                    const std::wstring dir = base + L"\\" + sub;
                    for (const auto& full : find_all(dir, L"*", 0, FILE_ATTRIBUTE_DIRECTORY, 2000))
                    {
                        if (!file_contains_needles(full, 8 * 1024 * 1024)) continue;
                        if (dry_run)
                        {
                            ++rep.jump_files;
                            rep.note(std::wstring(L"JumpList: ") + sub);
                        }
                        else if (DeleteFileW(full.c_str()))
                        {
                            ++rep.jump_files;
                            if (rep.jump_files <= 3)
                                rep.note(std::wstring(L"JumpList: ") + sub);
                        }
                    }
                }
            }
        }

        inline void scrub_powershell(bool dry_run, HiddenTraceReport& rep)
        {
            auto line_matches = [](const std::string& line) {
                if (blob_matches(reinterpret_cast<const BYTE*>(line.data()),
                                 static_cast<DWORD>(line.size())))
                    return true;
                std::string low = line;
                for (auto& c : low) c = static_cast<char>(tolower(static_cast<unsigned char>(c)));
                for (const auto& n : ascii_needles())
                    if (low.find(n) != std::string::npos) return true;
                return false;
            };
            auto wide_line_matches = [](const std::wstring& line) {
                if (wide_matches(line)) return true;
                std::string utf8;
                for (wchar_t c : line) utf8.push_back(c < 128 ? static_cast<char>(tolower(static_cast<unsigned char>(c))) : '\0');
                for (const auto& n : ascii_needles())
                    if (utf8.find(n) != std::string::npos) return true;
                return false;
            };

            for (const auto& prof : profile_dirs())
            {
                const std::wstring path = prof +
                    L"\\AppData\\Roaming\\Microsoft\\Windows\\PowerShell\\PSReadLine\\ConsoleHost_history.txt";
                HANDLE h = CreateFileW(path.c_str(), GENERIC_READ | (dry_run ? 0 : GENERIC_WRITE),
                    FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL, nullptr);
                if (h == INVALID_HANDLE_VALUE) continue;

                LARGE_INTEGER sz{};
                if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0 || sz.QuadPart > 8 * 1024 * 1024)
                {
                    CloseHandle(h);
                    continue;
                }
                std::string text(static_cast<size_t>(sz.QuadPart), '\0');
                DWORD read = 0;
                if (!ReadFile(h, text.data(), static_cast<DWORD>(text.size()), &read, nullptr))
                {
                    CloseHandle(h);
                    continue;
                }
                text.resize(read);
                const bool utf16 = text.size() >= 2 && text[1] == '\0';

                int matched = 0;
                std::string out;
                if (utf16)
                {
                    const size_t chars = text.size() / 2;
                    std::wstring wtext(reinterpret_cast<const wchar_t*>(text.data()), chars);
                    std::vector<std::wstring> kept;
                    size_t start = 0;
                    for (size_t i = 0; i <= wtext.size(); ++i)
                    {
                        if (i == wtext.size() || wtext[i] == L'\n')
                        {
                            std::wstring line = wtext.substr(start, i - start);
                            if (!line.empty() && line.back() == L'\r') line.pop_back();
                            if (wide_line_matches(line)) ++matched;
                            else kept.push_back(std::move(line));
                            start = i + 1;
                        }
                    }
                    if (!dry_run && matched > 0)
                    {
                        std::wstring rebuilt;
                        for (const auto& line : kept) { rebuilt += line; rebuilt += L"\r\n"; }
                        out.assign(reinterpret_cast<const char*>(rebuilt.data()), rebuilt.size() * 2);
                    }
                }
                else
                {
                    std::vector<std::string> kept;
                    size_t start = 0;
                    for (size_t i = 0; i <= text.size(); ++i)
                    {
                        if (i == text.size() || text[i] == '\n')
                        {
                            std::string line = text.substr(start, i - start);
                            if (!line.empty() && line.back() == '\r') line.pop_back();
                            if (line_matches(line)) ++matched;
                            else kept.push_back(std::move(line));
                            start = i + 1;
                        }
                    }
                    if (!dry_run && matched > 0)
                    {
                        for (const auto& line : kept) { out += line; out.push_back('\n'); }
                    }
                }

                if (matched > 0)
                {
                    rep.powershell += matched;
                    rep.note(L"PSReadLine history");
                    if (!dry_run)
                    {
                        SetFilePointer(h, 0, nullptr, FILE_BEGIN);
                        DWORD written = 0;
                        if (!out.empty())
                            WriteFile(h, out.data(), static_cast<DWORD>(out.size()), &written, nullptr);
                        SetEndOfFile(h);
                    }
                }
                CloseHandle(h);
            }
        }

        // Stop a service briefly for cleanup, remembering whether it was running
        // so the caller can bring it back. Shared service names are stable
        // regardless of Windows display language.
        inline bool stop_service_for_cleanup(const wchar_t* name, bool& was_running)
        {
            was_running = false;
            const wchar_t* reg_name = nullptr;
            if (wcscmp(name, L"CDPSvc") == 0) reg_name = L"CDPSvc";
            else if (wcscmp(name, L"CDPUserSvc") == 0) reg_name = L"CDPUserSvc";
            else return false;

            SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
            if (!scm) return false;
            SC_HANDLE svc = OpenServiceW(scm, reg_name,
                SERVICE_STOP | SERVICE_QUERY_STATUS | SERVICE_START);
            if (!svc) { CloseServiceHandle(scm); return false; }

            SERVICE_STATUS_PROCESS ssp{};
            DWORD bytes = 0;
            bool ok = false;
            if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO,
                    reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp), &bytes))
            {
                if (ssp.dwCurrentState != SERVICE_STOPPED)
                {
                    was_running = true;
                    SERVICE_STATUS ss{};
                    if (ControlService(svc, SERVICE_CONTROL_STOP, &ss))
                    {
                        ok = true;
                        for (int i = 0; i < 40; ++i)
                        {
                            if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO,
                                    reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp), &bytes) &&
                                ssp.dwCurrentState == SERVICE_STOPPED)
                                break;
                            Sleep(50);
                        }
                    }
                }
                else
                {
                    ok = true;
                }
            }
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            return ok;
        }

        inline void start_service_after_cleanup(const wchar_t* name)
        {
            const wchar_t* reg_name = nullptr;
            if (wcscmp(name, L"CDPSvc") == 0) reg_name = L"CDPSvc";
            else return;
            SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
            if (!scm) return;
            SC_HANDLE svc = OpenServiceW(scm, reg_name, SERVICE_START);
            if (svc)
            {
                StartServiceW(svc, 0, nullptr);
                CloseServiceHandle(svc);
            }
            CloseServiceHandle(scm);
        }

        // Windows Timeline: ActivitiesCache.db exists on every Windows install,
        // so mere presence is NOT a game leak. Read the SQLite image (shared
        // read) and only flag databases that actually contain game/anti-cheat
        // strings. Clean mode stops CDPSvc first so SQLite releases the file,
        // deletes the whole db+wal+shm group, and schedules locked files for
        // reboot deletion as a fallback.
        inline void scrub_timeline(bool dry_run, HiddenTraceReport& rep)
        {
            bool service_was_running = false;
            // In clean mode freeze the Timeline service first so SQLite drops
            // its file locks and the content scan sees the real database.
            if (!dry_run)
                stop_service_for_cleanup(L"CDPSvc", service_was_running);

            std::vector<std::wstring> hit_dirs;
            for (const auto& prof : profile_dirs())
            {
                const std::wstring base = prof + L"\\AppData\\Local\\ConnectedDevicesPlatform";
                for (const auto& sub : find_all(base, L"*", FILE_ATTRIBUTE_DIRECTORY, 0, 32))
                {
                    const auto files = find_all(sub, L"ActivitiesCache.db*", 0,
                                                 FILE_ATTRIBUTE_DIRECTORY, 16);
                    bool hit = false;
                    for (const auto& f : files)
                    {
                        if (file_contains_needles(f, 16 * 1024 * 1024))
                        {
                            hit = true;
                            break;
                        }
                    }
                    if (hit)
                        hit_dirs.push_back(sub);
                }
            }

            if (dry_run)
            {
                if (!hit_dirs.empty())
                {
                    rep.timeline += static_cast<int>(hit_dirs.size());
                    rep.note(L"Timeline: ActivitiesCache.db");
                }
                return;
            }

            for (const auto& sub : hit_dirs)
            {
                const auto files = find_all(sub, L"ActivitiesCache.db*", 0,
                                             FILE_ATTRIBUTE_DIRECTORY, 16);
                bool removed_any = false;
                for (const auto& f : files)
                {
                    if (DeleteFileW(f.c_str()))
                        removed_any = true;
                    else if (MoveFileExW(f.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT))
                        removed_any = true;
                }
                if (removed_any)
                {
                    ++rep.timeline;
                    if (rep.timeline <= 3)
                        rep.note(L"Timeline: ActivitiesCache.db");
                }
            }

            if (service_was_running)
                start_service_after_cleanup(L"CDPSvc");
        }

        // MuiCache strings such as "D:\...\ROB RUN.exe.FriendlyAppName" and
        // "start_protected_game.exe.FriendlyAppName". Covers HKCU plus every
        // loaded <SID>_Classes hive so an elevated admin run wipes the
        // player's profile, not its own.
        inline void scrub_muicache(bool dry_run, HiddenTraceReport& rep)
        {
            auto match = [](LPCWSTR name, DWORD type, const std::vector<BYTE>& data) {
                return value_matches(name, type, data);
            };
            int budget = 2000;
            const std::wstring rel =
                L"Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache";
            sweep_values(HKEY_CURRENT_USER, rel, dry_run, budget, L"MuiCache", rep, rep.muicache, match);
            for (const auto& key : hku_subkeys())
            {
                if (!key.ends_with(L"_Classes")) continue;
                std::wstring base = key.substr(0, key.size() - 8); // strip "_Classes"
                if (!is_real_sid(base)) continue;
                std::wstring path = key + L"\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache";
                sweep_values(HKEY_USERS, path, dry_run, budget, L"MuiCache", rep, rep.muicache, match);
            }
        }

        // Windows Firewall rules created for the game executables. These live
        // under SharedAccess and name the install path (ROB RUN.exe,
        // start_protected_game.exe, EasyAntiCheat); Revo removes them too.
        inline void scrub_firewall(bool dry_run, HiddenTraceReport& rep)
        {
            static const wchar_t* kKeys[] = {
                L"SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules",
                L"SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\RestrictedServices\\AppIso\\FirewallRules",
                L"SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\StandardProfile\\AuthorizedApplications\\List",
                L"SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\DomainProfile\\AuthorizedApplications\\List",
                L"SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\PublicProfile\\AuthorizedApplications\\List"
            };
            auto match = [](LPCWSTR name, DWORD type, const std::vector<BYTE>& data) {
                return value_matches(name, type, data);
            };
            for (const wchar_t* sub : kKeys)
            {
                sweep_values(HKEY_LOCAL_MACHINE, sub, dry_run, 4000,
                             L"Firewall rule", rep, rep.firewall, match);
            }
        }

        inline bool key_present(HKEY root, const std::wstring& path)
        {
            HKEY hk = nullptr;
            if (RegOpenKeyExW(root, path.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS)
                return false;
            RegCloseKey(hk);
            return true;
        }

        inline void delete_reg_tree_counted(HKEY root, const std::wstring& path,
                                            bool dry_run, const std::wstring& label,
                                            HiddenTraceReport& rep, int& counter)
        {
            if (!key_present(root, path))
                return;
            if (dry_run)
            {
                ++counter;
                rep.note(label);
                return;
            }
            if (RegDeleteTreeW(root, path.c_str()) == ERROR_SUCCESS)
            {
                ++counter;
                rep.note(label);
            }
        }

        // %LOCALAPPDATA%\CrashDumps entries referencing the game, Unity, EAC or Steam.
        inline void scrub_crashdumps(bool dry_run, HiddenTraceReport& rep)
        {
            wchar_t* la = nullptr;
            if (FAILED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &la)) || !la)
                return;
            const std::wstring dir = std::wstring(la) + L"\\CrashDumps";
            CoTaskMemFree(la);
            WIN32_FIND_DATAW fd{};
            HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
            if (h == INVALID_HANDLE_VALUE)
                return;
            std::vector<std::wstring> hits;
            do
            {
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
                    continue;
                const std::wstring fn = fd.cFileName;
                if (wide_matches(fn))
                    hits.push_back(fn);
            } while (FindNextFileW(h, &fd));
            FindClose(h);
            for (const auto& fn : hits)
            {
                if (dry_run)
                {
                    ++rep.programdata;
                    rep.note(L"CrashDumps\\" + fn);
                }
                else
                {
                    std::error_code ec;
                    std::filesystem::remove(dir + L"\\" + fn, ec);
                    if (!ec)
                    {
                        ++rep.programdata;
                        rep.note(L"CrashDumps\\" + fn);
                    }
                }
            }
        }

        // Steam uninstall registration + per-app Steam keys for app 4262460.
        inline void scrub_steam_registration(bool dry_run, HiddenTraceReport& rep)
        {
            const std::wstring uninst =
                L"Microsoft\\Windows\\CurrentVersion\\Uninstall\\Steam App 4262460";
            delete_reg_tree_counted(HKEY_LOCAL_MACHINE,
                L"SOFTWARE\\" + uninst, dry_run, L"Uninstall\\Steam App 4262460",
                rep, rep.uninstall);
            delete_reg_tree_counted(HKEY_LOCAL_MACHINE,
                L"SOFTWARE\\WOW6432Node\\" + uninst, dry_run, L"Uninstall\\Steam App 4262460",
                rep, rep.uninstall);
            delete_reg_tree_counted(HKEY_CURRENT_USER,
                L"Software\\" + uninst, dry_run, L"Uninstall\\Steam App 4262460",
                rep, rep.uninstall);

            const std::wstring apps_rel = L"Software\\Valve\\Steam\\Apps\\4262460";
            delete_reg_tree_counted(HKEY_CURRENT_USER, apps_rel, dry_run,
                L"Steam\\Apps\\4262460", rep, rep.steam_apps);
            delete_reg_tree_counted(HKEY_LOCAL_MACHINE,
                L"SOFTWARE\\WOW6432Node\\Valve\\Steam\\Apps\\4262460", dry_run,
                L"Steam\\Apps\\4262460", rep, rep.steam_apps);
            delete_reg_tree_counted(HKEY_LOCAL_MACHINE,
                L"SOFTWARE\\Valve\\Steam\\Apps\\4262460", dry_run,
                L"Steam\\Apps\\4262460", rep, rep.steam_apps);

            for (const auto& key : hku_subkeys())
            {
                if (!is_real_sid(key)) continue;
                delete_reg_tree_counted(HKEY_USERS,
                    key + L"\\" + uninst, dry_run, L"Uninstall\\Steam App 4262460",
                    rep, rep.uninstall);
                delete_reg_tree_counted(HKEY_USERS,
                    key + L"\\" + apps_rel, dry_run, L"Steam\\Apps\\4262460",
                    rep, rep.steam_apps);
            }
        }

        inline void scrub_programdata(bool dry_run, HiddenTraceReport& rep)
        {
            wchar_t* pd = nullptr;
            if (FAILED(SHGetKnownFolderPath(FOLDERID_ProgramData, 0, nullptr, &pd)) || !pd)
                return;
            const std::wstring root(pd);
            CoTaskMemFree(pd);
            static const wchar_t* kDirs[] = {
                L"\\EasyAntiCheat",
                L"\\EasyAntiCheat_EOS",
                L"\\Epic\\EasyAntiCheat",
                L"\\Epic\\EpicGamesLauncher\\Data\\Logs"
            };
            for (const wchar_t* rel : kDirs)
            {
                const std::wstring full = root + rel;
                if (GetFileAttributesW(full.c_str()) == INVALID_FILE_ATTRIBUTES)
                    continue;
                if (dry_run)
                {
                    rep.programdata += 1;
                    rep.note(std::wstring(L"ProgramData") + rel);
                }
                else
                {
                    std::error_code ec;
                    std::filesystem::remove_all(full, ec);
                    if (!ec && GetFileAttributesW(full.c_str()) == INVALID_FILE_ATTRIBUTES)
                    {
                        ++rep.programdata;
                        rep.note(std::wstring(L"ProgramData") + rel);
                    }
                }
            }
        }
    } // namespace hidden_detail

    inline HiddenTraceReport clean_hidden_traces(bool dry_run = false)
    {
        using namespace hidden_detail;
        HiddenTraceReport rep;

        scrub_userassist(dry_run, rep);

        scrub_users_key(L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs",
                        2, 20000, L"RecentDocs", dry_run, rep.recentdocs, rep);
        scrub_users_key(L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\ComDlg32",
                        2, 20000, L"ComDlg32", dry_run, rep.comdlg32, rep);
        scrub_users_key(L"Software\\Microsoft\\Windows\\Shell\\BagMRU",
                        6, 20000, L"BagMRU", dry_run, rep.bagmru, rep);
        scrub_users_key(L"Software\\Microsoft\\Windows\\ShellNoRoam\\BagMRU",
                        6, 20000, L"BagMRU", dry_run, rep.bagmru, rep);
        scrub_users_key(L"Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU",
                        6, 20000, L"BagMRU", dry_run, rep.bagmru, rep);
        scrub_users_key(L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\FeatureUsage",
                        4, 20000, L"FeatureUsage", dry_run, rep.feature_usage, rep);
        scrub_users_key(L"Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags",
                        3, 20000, L"AppCompatFlags", dry_run, rep.appcompat, rep);
        scrub_users_key(L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\TypedPaths",
                        1, 20000, L"TypedPaths", dry_run, rep.typed_paths, rep);
        scrub_users_key(L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU",
                        1, 20000, L"RunMRU", dry_run, rep.run_mru, rep);
        scrub_users_key(L"Software\\Microsoft\\Windows\\CurrentVersion\\Search\\WordWheelQuery",
                        1, 8000, L"SearchMRU", dry_run, rep.search_mru, rep);
        scrub_users_key(L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentApps",
                        2, 8000, L"RecentApps", dry_run, rep.search_mru, rep);
        scrub_users_key(L"Software\\Microsoft\\Windows\\CurrentVersion\\Search\\RecentApps",
                        2, 8000, L"SearchRecentApps", dry_run, rep.search_mru, rep);
        scrub_users_key(L"System\\GameConfigStore",
                        4, 8000, L"GameConfigStore", dry_run, rep.game_dvr, rep);
        scrub_users_key(L"Software\\Microsoft\\Windows\\CurrentVersion\\GameDVR",
                        3, 8000, L"GameDVR", dry_run, rep.game_dvr, rep);
        scrub_users_key(L"Software\\Microsoft\\GameBar",
                        3, 8000, L"GameBar", dry_run, rep.game_dvr, rep);

        scrub_recent_links(dry_run, rep);
        scrub_jump_files(dry_run, rep);
        scrub_powershell(dry_run, rep);
        scrub_timeline(dry_run, rep);
        scrub_programdata(dry_run, rep);
        scrub_crashdumps(dry_run, rep);
        scrub_muicache(dry_run, rep);
        scrub_firewall(dry_run, rep);
        scrub_steam_registration(dry_run, rep);
        return rep;
    }
} // namespace forensics

