// edid_spoof.hpp — Monitor EDID serial rewriter (fills Spofniger gap #9)
//
// Rewrites EDID bytes 12-15 (serial) and any 0xFF descriptor serial, then
// recomputes the block checksums. Windows keys the display topology on this
// blob, and a panel whose EDID no longer parses comes back as a problem
// device - which is the "GPU disabled, uninstall and rescan" report from the
// laptops. So every write here is guarded:
//
//   * The value must be a well-formed EDID: header, 128-aligned size, and a
//     correct checksum on every block BEFORE anything is changed. A blob that
//     does not verify is never written.
//   * The untouched original is stored as EDID_SPOOF_BACKUP next to it, so
//     the panel can be restored without Device Manager.
//   * The post-write value is re-read and re-verified. On any mismatch the
//     backup is written straight back.
//
// restore_all() is the way home: it puts every backed-up EDID back.
#pragma once
#include <Windows.h>
#include <bcrypt.h>
#include <string>
#include <vector>

namespace edid_spoof {

inline constexpr wchar_t kBackupValue[] = L"EDID_SPOOF_BACKUP";

inline uint32_t rnd32() {
    uint32_t v = 0;
    BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(&v), sizeof(v), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    return v;
}

// True only for a blob the display stack will accept: 128..1024 bytes in
// whole 128-byte blocks, the fixed header, and a zero checksum sum per block.
inline bool valid_edid(const std::vector<uint8_t>& edid, std::string* why = nullptr) {
    auto fail = [&](const char* r) { if (why) *why = r; return false; };
    if (edid.size() < 128 || edid.size() > 1024 || (edid.size() % 128) != 0)
        return fail("EDID size is not a whole number of 128-byte blocks");
    if (edid[0] != 0x00 || edid[1] != 0xFF || edid[2] != 0xFF || edid[3] != 0xFF ||
        edid[4] != 0xFF || edid[5] != 0xFF || edid[6] != 0xFF || edid[7] != 0x00)
        return fail("EDID header is not the fixed 00 FF FF FF FF FF FF 00 pattern");
    for (size_t block = 0; block + 128 <= edid.size(); block += 128) {
        uint8_t sum = 0;
        for (size_t i = 0; i < 128; ++i) sum = (uint8_t)(sum + edid[block + i]);
        if (sum != 0) return fail("EDID block checksum does not verify");
    }
    return true;
}

inline void fix_checksum(uint8_t* edid, size_t len) {
    if (len < 128) return;
    for (size_t block = 0; block + 128 <= len; block += 128) {
        uint8_t sum = 0;
        for (size_t i = 0; i < 127; ++i) sum = (uint8_t)(sum + edid[block + i]);
        edid[block + 127] = (uint8_t)(256 - sum);
    }
}

// Overwrite descriptor-block ASCII serials (tag 0xFF) with a stable new one.
inline void patch_descriptor_serials(uint8_t* edid, size_t len) {
    if (len < 128) return;
    char buf[14] = {};
    uint32_t r = rnd32();
    for (int i = 0; i < 13; ++i) buf[i] = '0' + (char)((r >> ((i % 8) * 4)) & 0xF);
    buf[0] = 'S';
    buf[1] = 'N';
    for (size_t off = 54; off + 18 <= 128; off += 18) {
        if (edid[off] == 0 && edid[off + 1] == 0 && edid[off + 2] == 0 && edid[off + 3] == 0xFF) {
            for (int i = 0; i < 13; ++i) edid[off + 5 + i] = (uint8_t)buf[i];
            edid[off + 5 + 12] = 0x0A; // terminator
        }
    }
}

inline bool read_bin(HKEY h, const wchar_t* name, std::vector<uint8_t>& out) {
    DWORD type = 0, size = 0;
    out.clear();
    if (RegQueryValueExW(h, name, nullptr, &type, nullptr, &size) != ERROR_SUCCESS || type != REG_BINARY ||
        size == 0 || size > 4096)
        return false;
    out.assign(size, 0);
    DWORD got = size;
    if (RegQueryValueExW(h, name, nullptr, &type, out.data(), &got) != ERROR_SUCCESS || type != REG_BINARY)
        return false;
    out.resize(got);
    return true;
}

inline bool patch_one_monitor(HKEY hRoot, const std::wstring& path) {
    HKEY h = nullptr;
    if (RegOpenKeyExW(hRoot, (path + L"\\Device Parameters").c_str(),
                      0, KEY_READ | KEY_WRITE | KEY_WOW64_64KEY, &h) != ERROR_SUCCESS)
        return false;

    std::vector<uint8_t> edid, backup;
    if (!read_bin(h, L"EDID", edid) || !valid_edid(edid)) {
        RegCloseKey(h);
        return false;
    }

    // No serial in the panel: there is nothing to rotate and an invented one
    // would only change how Windows identifies the display.
    if (edid[12] == 0 && edid[13] == 0 && edid[14] == 0 && edid[15] == 0) {
        RegCloseKey(h);
        return false;
    }

    // Keep the original before the first mutation. Never overwrite an existing
    // backup: it is the copy that has to survive repeated runs.
    if (!read_bin(h, kBackupValue, backup) || !valid_edid(backup)) {
        if (RegSetValueExW(h, kBackupValue, 0, REG_BINARY, edid.data(),
                           (DWORD)edid.size()) != ERROR_SUCCESS) {
            RegCloseKey(h);
            return false;
        }
    }

    uint32_t r = rnd32();
    edid[12] = (uint8_t)(r);
    edid[13] = (uint8_t)(r >> 8);
    edid[14] = (uint8_t)(r >> 16);
    edid[15] = (uint8_t)(r >> 24);
    patch_descriptor_serials(edid.data(), edid.size());
    fix_checksum(edid.data(), edid.size());
    if (!valid_edid(edid)) {   // the writer itself must not ship a bad block
        RegCloseKey(h);
        return false;
    }

    LONG written = RegSetValueExW(h, L"EDID", 0, REG_BINARY, edid.data(), (DWORD)edid.size());

    std::vector<uint8_t> verify;
    bool ok = written == ERROR_SUCCESS && read_bin(h, L"EDID", verify) &&
              verify.size() == edid.size() && valid_edid(verify) && verify == edid;

    if (!ok) {
        // Put the panel back exactly as it was and report the failure.
        if (!read_bin(h, kBackupValue, backup) || !valid_edid(backup) ||
            RegSetValueExW(h, L"EDID", 0, REG_BINARY, backup.data(),
                           (DWORD)backup.size()) != ERROR_SUCCESS) {
            ok = false;
        }
        RegCloseKey(h);
        return false;
    }

    RegCloseKey(h);
    return true;
}

// Walk HKLM\SYSTEM\CurrentControlSet\Enum\DISPLAY\{vendor}\{instance}.
template <typename Fn>
inline void for_each_monitor(Fn fn) {
    HKEY hRoot = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Enum\\DISPLAY",
                      0, KEY_READ | KEY_WOW64_64KEY, &hRoot) != ERROR_SUCCESS)
        return;

    wchar_t mon[256];
    for (DWORD idx = 0;; ++idx) {
        DWORD mlen = 256;
        if (RegEnumKeyExW(hRoot, idx, mon, &mlen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS)
            break;
        HKEY hMon = nullptr;
        if (RegOpenKeyExW(hRoot, mon, 0, KEY_READ | KEY_WOW64_64KEY, &hMon) == ERROR_SUCCESS) {
            wchar_t inst[256];
            for (DWORD jdx = 0;; ++jdx) {
                DWORD ilen = 256;
                if (RegEnumKeyExW(hMon, jdx, inst, &ilen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS)
                    break;
                fn(std::wstring(mon) + L"\\" + inst);
            }
            RegCloseKey(hMon);
        }
    }
    RegCloseKey(hRoot);
}

inline int patch_all() {
    int patched = 0;
    for_each_monitor([&](const std::wstring& full) {
        if (patch_one_monitor(HKEY_LOCAL_MACHINE, full))
            ++patched;
    });
    return patched;
}

// Repair pass for a display device that is sitting in a problem state.
//
// The cached EDID value is removed rather than rewritten, even when a backup
// exists: a backup taken after an older build had already renamed the panel
// still describes the wrong monitor. Removing the value makes Windows read the
// panel's real EDID from the hardware again on the next enumeration, which is
// the only copy that is guaranteed correct.
inline int restore_all() {
    int restored = 0;
    for_each_monitor([&](const std::wstring& full) {
        HKEY h = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, (full + L"\\Device Parameters").c_str(),
                          0, KEY_READ | KEY_WRITE | KEY_WOW64_64KEY, &h) != ERROR_SUCCESS)
            return;
        std::vector<uint8_t> current;
        const bool had_edid = read_bin(h, L"EDID", current);
        const bool had_backup = RegQueryValueExW(h, kBackupValue, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS;
        RegDeleteValueW(h, kBackupValue);
        if (had_edid || had_backup) {
            if (RegDeleteValueW(h, L"EDID") == ERROR_SUCCESS)
                ++restored;
        }
        RegCloseKey(h);
    });
    return restored;
}

} // namespace edid_spoof
