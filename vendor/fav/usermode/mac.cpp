#include "usermode.h"
#include "realistic_ids.hpp"
#include <devguid.h>
#include <setupapi.h>
#include <cfgmgr32.h>
#include <cstdio>

#pragma comment(lib, "setupapi.lib")
#pragma comment(lib, "advapi32.lib")

namespace {

constexpr wchar_t kNetClass[] =
    L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e972-e325-11ce-bfc1-08002be10318}";
constexpr DWORD kNcfPhysical = 0x4;

std::wstring MacToText(const std::vector<BYTE> &mac)
{
    wchar_t buf[16];
    swprintf_s(buf, L"%02X%02X%02X%02X%02X%02X",
               mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    return std::wstring(buf);
}

bool StartsWithInsensitive(const wchar_t *s, const wchar_t *prefix)
{
    if (!s || !prefix)
        return false;
    size_t len = wcslen(prefix);
    return _wcsnicmp(s, prefix, len) == 0;
}

bool ContainsInsensitive(const wchar_t *s, const wchar_t *needle)
{
    if (!s || !needle || !*needle)
        return false;
    size_t nlen = wcslen(needle);
    for (const wchar_t *p = s; *p; ++p) {
        if (_wcsnicmp(p, needle, nlen) == 0)
            return true;
    }
    return false;
}

bool IsPhysicalDeviceInstance(const wchar_t *instId)
{
    if (!instId || !*instId)
        return false;
    bool okBus = StartsWithInsensitive(instId, L"PCI\\") ||
                 StartsWithInsensitive(instId, L"USB\\") ||
                 StartsWithInsensitive(instId, L"BTH\\");
    if (!okBus)
        return false;
    static const wchar_t *kBlocked[] = {
        L"tap", L"wintun", L"wireguard", L"vpn", L"vmware", L"vbox", L"kdnic", L"loopback"
    };
    for (const wchar_t *tag : kBlocked) {
        if (ContainsInsensitive(instId, tag))
            return false;
    }
    return true;
}

bool IsPhysicalAdapterKey(HKEY k)
{
    wchar_t componentId[256]{};
    DWORD cbComp = sizeof(componentId);
    DWORD typeComp = 0;
    if (RegQueryValueExW(k, L"ComponentId", nullptr, &typeComp,
                         reinterpret_cast<LPBYTE>(componentId), &cbComp) != ERROR_SUCCESS ||
        typeComp != REG_SZ || componentId[0] == L'\0')
        return false;

    bool isBtPan = ContainsInsensitive(componentId, L"ms_bthpan");

    DWORD characteristics = 0;
    DWORD cbChar = sizeof(characteristics);
    DWORD typeChar = 0;
    if (!isBtPan &&
        (RegQueryValueExW(k, L"Characteristics", nullptr, &typeChar,
                          reinterpret_cast<LPBYTE>(&characteristics), &cbChar) != ERROR_SUCCESS ||
         typeChar != REG_DWORD || (characteristics & kNcfPhysical) == 0))
        return false;

    if (!isBtPan &&
        (ContainsInsensitive(componentId, L"ms_") ||
         ContainsInsensitive(componentId, L"tap") ||
         ContainsInsensitive(componentId, L"wintun") ||
         ContainsInsensitive(componentId, L"wireguard") ||
         ContainsInsensitive(componentId, L"vpn") ||
         ContainsInsensitive(componentId, L"vmware") ||
         ContainsInsensitive(componentId, L"vbox")))
        return false;

    wchar_t instId[256]{};
    DWORD cbInst = sizeof(instId);
    DWORD typeInst = 0;
    if (RegQueryValueExW(k, L"DeviceInstanceID", nullptr, &typeInst,
                         reinterpret_cast<LPBYTE>(instId), &cbInst) == ERROR_SUCCESS &&
        typeInst == REG_SZ && instId[0] != L'\0') {
        if (!IsPhysicalDeviceInstance(instId))
            return false;
    }

    return true;
}

std::string ReadAdapterDescNarrow(HKEY k)
{
    wchar_t desc[256]{};
    DWORD cb = sizeof(desc), type = 0;
    if (RegQueryValueExW(k, L"DriverDesc", nullptr, &type, reinterpret_cast<LPBYTE>(desc), &cb) == ERROR_SUCCESS &&
        type == REG_SZ) {
        std::string out;
        for (size_t i = 0; desc[i]; ++i)
            out.push_back(desc[i] < 128 ? static_cast<char>(desc[i]) : ' ');
        return out;
    }
    return {};
}

std::wstring ReadAdapterStringProp(HKEY k, const wchar_t *name)
{
    wchar_t buf[512]{};
    DWORD cb = sizeof(buf) - sizeof(wchar_t), type = 0;
    if (RegQueryValueExW(k, name, nullptr, &type, reinterpret_cast<LPBYTE>(buf), &cb) == ERROR_SUCCESS &&
        (type == REG_SZ || type == REG_MULTI_SZ || type == REG_EXPAND_SZ)) {
        return std::wstring(buf);
    }
    return {};
}

bool ReadAdapterDwordProp(HKEY k, const wchar_t *name, DWORD &out)
{
    DWORD val = 0, cb = sizeof(val), type = 0;
    if (RegQueryValueExW(k, name, nullptr, &type, reinterpret_cast<LPBYTE>(&val), &cb) == ERROR_SUCCESS) {
        if (type == REG_DWORD && cb == sizeof(DWORD)) {
            out = val;
            return true;
        }
        if (type == REG_SZ) {
            wchar_t tmp[32]{};
            DWORD cbs = sizeof(tmp) - sizeof(wchar_t), ts = 0;
            if (RegQueryValueExW(k, name, nullptr, &ts, reinterpret_cast<LPBYTE>(tmp), &cbs) == ERROR_SUCCESS) {
                out = static_cast<DWORD>(_wtoi(tmp));
                return true;
            }
        }
    }
    return false;
}

bool IsWirelessOrBluetoothAdapterKey(HKEY k, const std::string &desc)
{
    DWORD ifType = 0, mediaType = 0, physMediaType = 0;
    if (ReadAdapterDwordProp(k, L"*IfType", ifType) && ifType == 71 /* IF_TYPE_IEEE80211 */)
        return true;
    if (ReadAdapterDwordProp(k, L"*MediaType", mediaType) && mediaType == 16 /* NdisMediumNative802_11 */)
        return true;
    if (ReadAdapterDwordProp(k, L"*PhysicalMediaType", physMediaType) &&
        (physMediaType == 9 /* NdisPhysicalMediumNative802_11 */ || physMediaType == 10 /* Bluetooth */))
        return true;

    HKEY ndiIf = nullptr;
    if (RegOpenKeyExW(k, L"Ndi\\Interfaces", 0, KEY_READ | KEY_WOW64_64KEY, &ndiIf) == ERROR_SUCCESS) {
        const std::wstring lower = ReadAdapterStringProp(ndiIf, L"LowerRange");
        const std::wstring upper = ReadAdapterStringProp(ndiIf, L"UpperRange");
        RegCloseKey(ndiIf);
        if (ContainsInsensitive(lower.c_str(), L"wlan") ||
            ContainsInsensitive(lower.c_str(), L"wifi") ||
            ContainsInsensitive(lower.c_str(), L"vwifi") ||
            ContainsInsensitive(lower.c_str(), L"native802") ||
            ContainsInsensitive(lower.c_str(), L"bthpan") ||
            ContainsInsensitive(upper.c_str(), L"wifi"))
            return true;
    }

    const std::wstring compId = ReadAdapterStringProp(k, L"ComponentId");
    if (ContainsInsensitive(compId.c_str(), L"bthpan") ||
        ContainsInsensitive(compId.c_str(), L"wlan") ||
        ContainsInsensitive(compId.c_str(), L"wifi"))
        return true;

    static const char *kWifiHints[] = {
        "wireless", "wi-fi", "wifi", "wlan", "802.11", "bluetooth",
        "rtl88", "rtl818", "rtl819", "rtl8723", "netwtw", "mt79", "mt76", "centrino"
    };
    for (const char *h : kWifiHints) {
        size_t nl = strlen(h);
        if (desc.size() >= nl) {
            for (size_t i = 0; i <= desc.size() - nl; ++i) {
                if (_strnicmp(desc.c_str() + i, h, nl) == 0)
                    return true;
            }
        }
    }
    return false;
}

void CleanupBogusNetworkCardsSubkeys()
{
    constexpr wchar_t kNetCards[] = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\NetworkCards";
    HKEY ncRoot = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kNetCards, 0, KEY_READ | KEY_WOW64_64KEY, &ncRoot) != ERROR_SUCCESS)
        return;

    for (DWORD i = 0; ; ++i) {
        wchar_t sub[64]{};
        DWORD slen = _countof(sub);
        if (RegEnumKeyExW(ncRoot, i, sub, &slen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS)
            break;
        HKEY cardKey = nullptr;
        if (RegOpenKeyExW(ncRoot, sub, 0, KEY_READ | KEY_WRITE | KEY_WOW64_64KEY, &cardKey) == ERROR_SUCCESS) {
            RegDeleteTreeW(cardKey, L"ServiceName");
            RegCloseKey(cardKey);
        }
    }
    RegCloseKey(ncRoot);
}

bool ParseGuidBraced(const wchar_t *s, GUID &out)
{
    if (!s || !*s)
        return false;
    unsigned long d1 = 0;
    unsigned int d2 = 0, d3 = 0;
    unsigned int b[8]{};
    const wchar_t *p = (*s == L'{') ? (s + 1) : s;
    if (swscanf_s(p, L"%08lX-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X",
                  &d1, &d2, &d3,
                  &b[0], &b[1], &b[2], &b[3], &b[4], &b[5], &b[6], &b[7]) != 11)
        return false;
    out.Data1 = d1;
    out.Data2 = static_cast<unsigned short>(d2);
    out.Data3 = static_cast<unsigned short>(d3);
    for (int i = 0; i < 8; ++i)
        out.Data4[i] = static_cast<unsigned char>(b[i]);
    return true;
}

} // namespace

namespace {
// defined further down, with the other NIC class-key helpers
int ClearNetworkAddressRecursive(HKEY parent, int depth);
}

bool ApplyMacOverride(const std::vector<BYTE> &mac, std::wstring &err,
                      std::vector<AppliedMacEntry> *out_applied)
{
    if (out_applied)
        out_applied->clear();
    if (mac.size() != 6) {
        err = L"mac must be 6 bytes";
        return false;
    }

    HKEY root = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kNetClass, 0, KEY_READ | KEY_WOW64_64KEY, &root) != ERROR_SUCCESS) {
        err = L"network class key not readable";
        return false;
    }

    int written = 0;

    // Purge first. A NetworkAddress left behind in a GUID-named sibling key (or
    // anywhere else in the subtree) is read by every checker and by the driver
    // property provider even after the numbered keys are rewritten, so the stale
    // value would shadow the new one. Clear the whole subtree, then write.
    ClearNetworkAddressRecursive(root, 0);

    for (DWORD i = 0; ; i++) {
        wchar_t sub[64]{};
        DWORD subLen = _countof(sub);
        if (RegEnumKeyExW(root, i, sub, &subLen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS)
            break;
        if (subLen == 0 || sub[0] < L'0' || sub[0] > L'9')
            continue;

        HKEY k = nullptr;
        if (RegOpenKeyExW(root, sub, 0, KEY_READ | KEY_WRITE | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS)
            continue;

        if (IsPhysicalAdapterKey(k)) {
            std::string desc = ReadAdapterDescNarrow(k);
            const bool wireless = IsWirelessOrBluetoothAdapterKey(k, desc);
            auto oui = realistic::oui_for(desc);
            std::vector<BYTE> uniqueMac(6);
            // Wired NICs keep a pure OEM unicast prefix (bits 0x01 & 0x02 clear).
            // IEEE 802.11 Wi-Fi / Bluetooth miniports (rtwlanu.sys, Netwtw*, etc.)
            // validate NetworkAddress on NdisReadNetworkAddress and silently ignore
            // any override unless the locally-administered unicast bit (0x02) is set.
            uniqueMac[0] = wireless
                ? static_cast<BYTE>((oui[0] & 0xFCu) | 0x02u)
                : static_cast<BYTE>(oui[0] & 0xFCu);
            uniqueMac[1] = oui[1];
            if (wireless && uniqueMac[0] == 0x02 && uniqueMac[1] == 0x02)
                uniqueMac[1] ^= 0x10u;
            uniqueMac[2] = oui[2];
            uniqueMac[3] = static_cast<BYTE>(mac[3] ^ (written * 0x37));
            uniqueMac[4] = static_cast<BYTE>(mac[4] ^ (written * 0x5D));
            uniqueMac[5] = static_cast<BYTE>(mac[5] ^ (written * 0x91));
            std::wstring value = MacToText(uniqueMac);

            RegDeleteValueW(k, L"OriginalNetworkAddress");
            RegDeleteValueW(k, L"InstallTimeStamp");
            RegDeleteValueW(k, L"NetworkInterfaceInstallTimestamp");
            LSTATUS st = RegSetValueExW(k, L"NetworkAddress", 0, REG_SZ,
                                        reinterpret_cast<const BYTE *>(value.c_str()),
                                        static_cast<DWORD>((value.size() + 1) * sizeof(wchar_t)));
            if (st == ERROR_SUCCESS) {
                written++;
                if (out_applied) {
                    wchar_t guidBuf[64]{};
                    DWORD cbGuid = sizeof(guidBuf), typeGuid = 0;
                    GUID g{};
                    if (RegQueryValueExW(k, L"NetCfgInstanceId", nullptr, &typeGuid,
                                         reinterpret_cast<LPBYTE>(guidBuf), &cbGuid) == ERROR_SUCCESS &&
                        typeGuid == REG_SZ && ParseGuidBraced(guidBuf, g)) {
                        AppliedMacEntry entry{};
                        entry.adapter_guid = g;
                        memcpy(entry.mac, uniqueMac.data(), 6);
                        entry.desc = desc;
                        entry.device_instance_id = ReadAdapterStringProp(k, L"DeviceInstanceID");
                        entry.is_wireless = wireless;
                        out_applied->push_back(entry);
                    }
                }
            }
        }
        RegCloseKey(k);
    }

    RegCloseKey(root);

    if (written == 0) {
        err = L"no physical adapters found under the network class key";
        return false;
    }
    return true;
}

std::vector<AppliedMacEntry> CollectVirtualWifiMacTargets(const std::vector<BYTE> &base_mac)
{
    std::vector<AppliedMacEntry> out;
    if (base_mac.size() != 6)
        return out;

    HKEY root = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kNetClass, 0, KEY_READ | KEY_WOW64_64KEY, &root) != ERROR_SUCCESS)
        return out;

    int vidx = 1;
    for (DWORD i = 0; ; i++) {
        wchar_t sub[64]{};
        DWORD subLen = _countof(sub);
        if (RegEnumKeyExW(root, i, sub, &subLen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS)
            break;
        if (subLen == 0 || sub[0] < L'0' || sub[0] > L'9')
            continue;

        HKEY k = nullptr;
        if (RegOpenKeyExW(root, sub, 0, KEY_READ | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS)
            continue;

        const std::wstring compId = ReadAdapterStringProp(k, L"ComponentId");
        const bool is_vwifi = ContainsInsensitive(compId.c_str(), L"vwifimp");
        if (is_vwifi) {
            wchar_t guidBuf[64]{};
            DWORD cbGuid = sizeof(guidBuf), typeGuid = 0;
            GUID g{};
            if (RegQueryValueExW(k, L"NetCfgInstanceId", nullptr, &typeGuid,
                                 reinterpret_cast<LPBYTE>(guidBuf), &cbGuid) == ERROR_SUCCESS &&
                typeGuid == REG_SZ && ParseGuidBraced(guidBuf, g)) {
                std::string desc = ReadAdapterDescNarrow(k);
                auto oui = realistic::oui_for(desc.empty() ? "wireless" : desc);
                AppliedMacEntry entry{};
                entry.adapter_guid = g;
                entry.desc = desc;
                entry.device_instance_id = ReadAdapterStringProp(k, L"DeviceInstanceID");
                entry.is_wireless = true;
                entry.kernel_only_sync = true;
                entry.mac[0] = static_cast<BYTE>((oui[0] & 0xFCu) | 0x02u);
                entry.mac[1] = oui[1];
                if (entry.mac[0] == 0x02 && entry.mac[1] == 0x02)
                    entry.mac[1] ^= 0x10u;
                entry.mac[2] = oui[2];
                entry.mac[3] = static_cast<BYTE>(base_mac[3] ^ (0xA5 + vidx * 0x29));
                entry.mac[4] = static_cast<BYTE>(base_mac[4] ^ (0x5B + vidx * 0x43));
                entry.mac[5] = static_cast<BYTE>(base_mac[5] ^ (0x7E + vidx * 0x1D));
                ++vidx;
                out.push_back(std::move(entry));
            }
        }
        RegCloseKey(k);
    }

    RegCloseKey(root);
    return out;
}

namespace {

// Recursive because the override is not always stored in the interface's own
// numbered key. Some installers (and some older builds of this tool) put
// NetworkAddress under a GUID-named subkey of the NIC class key, or one level
// deeper under a per-instance key - and a sweep that only looks at the numbered
// siblings deletes nothing while reporting success. Every checker that matters
// enumerates the whole subtree, so the clear has to cover the whole subtree.
int ClearNetworkAddressRecursive(HKEY parent, int depth)
{
    if (depth > 3)
        return 0;

    int removed = 0;
    for (DWORD i = 0; ; i++) {
        wchar_t sub[256]{};
        DWORD subLen = _countof(sub);
        if (RegEnumKeyExW(parent, i, sub, &subLen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS)
            break;

        HKEY child = nullptr;
        if (RegOpenKeyExW(parent, sub, 0, KEY_SET_VALUE | KEY_READ | KEY_WOW64_64KEY, &child) != ERROR_SUCCESS) {
            subLen = _countof(sub);
            continue;
        }

        if (RegDeleteValueW(child, L"NetworkAddress") == ERROR_SUCCESS)
            ++removed;
        RegDeleteValueW(child, L"OriginalNetworkAddress");

        removed += ClearNetworkAddressRecursive(child, depth + 1);
        RegCloseKey(child);
        subLen = _countof(sub);
    }
    return removed;
}

int CountNetworkAddressRecursive(HKEY parent, int depth)
{
    if (depth > 3)
        return 0;

    int present = 0;
    for (DWORD i = 0; ; i++) {
        wchar_t sub[256]{};
        DWORD subLen = _countof(sub);
        if (RegEnumKeyExW(parent, i, sub, &subLen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS)
            break;

        HKEY child = nullptr;
        if (RegOpenKeyExW(parent, sub, 0, KEY_READ | KEY_WOW64_64KEY, &child) != ERROR_SUCCESS) {
            subLen = _countof(sub);
            continue;
        }

        DWORD type = 0, cb = 0;
        if (RegQueryValueExW(child, L"NetworkAddress", nullptr, &type, nullptr, &cb) == ERROR_SUCCESS)
            ++present;

        present += CountNetworkAddressRecursive(child, depth + 1);
        RegCloseKey(child);
        subLen = _countof(sub);
    }
    return present;
}

} // namespace

bool ClearMacOverride(std::wstring &err)
{
    CleanupBogusNetworkCardsSubkeys();

    HKEY root = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kNetClass, 0, KEY_READ | KEY_WOW64_64KEY, &root) != ERROR_SUCCESS) {
        err = L"network class key not readable";
        return false;
    }

    // The class key itself never holds the value; each interface subkey does.
    ClearNetworkAddressRecursive(root, 0);
    const int remaining = CountNetworkAddressRecursive(root, 0);
    RegCloseKey(root);

    // Trust the readback, not the delete return codes: a key opened without
    // KEY_SET_VALUE, a redirected 32-bit view, or an ACL silently costs the
    // delete. A "removed" line followed by a failing audit is worse than no
    // line at all, so success means the value is provably gone afterwards.
    if (remaining > 0) {
        err = L"NetworkAddress still present in " + std::to_wstring(remaining) + L" interface key(s)";
        return false;
    }

    // Nothing left anywhere in the subtree: the invariant "permanent == current
    // == what the kernel patch wrote" holds whether or not this call had to
    // delete anything.
    err.clear();
    return true;
}

namespace {

bool IsDeviceWirelessOrUsb(HDEVINFO set, SP_DEVINFO_DATA &dd, const wchar_t *instId)
{
    if (instId && StartsWithInsensitive(instId, L"USB\\"))
        return true;

    HKEY drvKey = SetupDiOpenDevRegKey(set, &dd, DICS_FLAG_GLOBAL, 0, DIREG_DRV, KEY_READ);
    if (drvKey != INVALID_HANDLE_VALUE) {
        const std::string desc = ReadAdapterDescNarrow(drvKey);
        const bool wireless = IsWirelessOrBluetoothAdapterKey(drvKey, desc);
        RegCloseKey(drvKey);
        if (wireless)
            return true;
    }
    return false;
}

bool ApplyPropChangeState(HDEVINFO set, SP_DEVINFO_DATA &dd, DWORD state, bool &out_needs_reboot)
{
    out_needs_reboot = false;
    SP_PROPCHANGE_PARAMS pc{};
    pc.ClassInstallHeader.cbSize = sizeof(SP_CLASSINSTALL_HEADER);
    pc.ClassInstallHeader.InstallFunction = DIF_PROPERTYCHANGE;
    pc.StateChange = state;
    pc.Scope = DICS_FLAG_GLOBAL;
    pc.HwProfile = 0;

    if (!SetupDiSetClassInstallParamsW(set, &dd, &pc.ClassInstallHeader, sizeof(pc)))
        return false;
    const BOOL ok = SetupDiCallClassInstaller(DIF_PROPERTYCHANGE, set, &dd);

    SP_DEVINSTALL_PARAMS_W dip{};
    dip.cbSize = sizeof(dip);
    if (SetupDiGetDeviceInstallParamsW(set, &dd, &dip)) {
        if (dip.Flags & (DI_NEEDREBOOT | DI_NEEDRESTART))
            out_needs_reboot = true;
    }
    return ok != FALSE;
}

bool RestartDeviceNode(HDEVINFO set, SP_DEVINFO_DATA &dd, bool prefer_cycle)
{
    bool need_reboot = false;
    if (!prefer_cycle) {
        if (ApplyPropChangeState(set, dd, DICS_PROPCHANGE, need_reboot) && !need_reboot) {
            ULONG st = 0, prob = 0;
            if (CM_Get_DevNode_Status(&st, &prob, dd.DevInst, 0) == CR_SUCCESS && prob == 0)
                return true;
        }
    }

    // USB and WDI wireless miniports (with child vwifibus/vwifimp_wfd PDOs) often
    // ignore or defer DICS_PROPCHANGE; cycling DICS_DISABLE -> DICS_ENABLE forces
    // a clean teardown/re-init so NdisReadNetworkAddress runs on driver start.
    bool disabled = ApplyPropChangeState(set, dd, DICS_DISABLE, need_reboot);
    if (!disabled)
        disabled = (CM_Disable_DevNode(dd.DevInst, 0) == CR_SUCCESS);

    if (disabled)
        Sleep(800);

    bool enabled = false;
    for (int attempt = 0; attempt < 4; ++attempt) {
        if (attempt > 0)
            Sleep(400);
        if (ApplyPropChangeState(set, dd, DICS_ENABLE, need_reboot) ||
            CM_Enable_DevNode(dd.DevInst, 0) == CR_SUCCESS) {
            ULONG st = 0, prob = 0;
            if (CM_Get_DevNode_Status(&st, &prob, dd.DevInst, 0) == CR_SUCCESS &&
                (st & DN_STARTED) != 0 && prob == 0) {
                enabled = true;
                break;
            }
            enabled = true;
        }
    }

    if (enabled && prefer_cycle)
        CM_Reenumerate_DevNode(dd.DevInst, 0);

    return enabled;
}

bool RestartAdaptersMatching(const std::vector<std::wstring> *only_instances)
{
    HDEVINFO set = SetupDiGetClassDevsW(&GUID_DEVCLASS_NET, nullptr, nullptr, DIGCF_PRESENT);
    if (set == INVALID_HANDLE_VALUE)
        return false;

    bool any = false;
    SP_DEVINFO_DATA dd{};
    dd.cbSize = sizeof(dd);

    for (DWORD i = 0; SetupDiEnumDeviceInfo(set, i, &dd); i++) {
        wchar_t instId[256]{};
        if (!SetupDiGetDeviceInstanceIdW(set, &dd, instId, _countof(instId), nullptr))
            continue;
        if (!IsPhysicalDeviceInstance(instId))
            continue;

        DWORD cfgFlags = 0;
        if (SetupDiGetDeviceRegistryPropertyW(set, &dd, SPDRP_CONFIGFLAGS, nullptr,
                                            reinterpret_cast<PBYTE>(&cfgFlags), sizeof(cfgFlags), nullptr)) {
            if (cfgFlags & 0x00000001u /* CONFIGFLAG_DISABLED */)
                continue;
        }

        if (only_instances && !only_instances->empty()) {
            bool matched = false;
            for (const auto &want : *only_instances) {
                if (!want.empty() && _wcsicmp(instId, want.c_str()) == 0) {
                    matched = true;
                    break;
                }
            }
            if (!matched)
                continue;
        }

        const bool prefer_cycle = IsDeviceWirelessOrUsb(set, dd, instId);
        if (RestartDeviceNode(set, dd, prefer_cycle))
            any = true;
    }

    SetupDiDestroyDeviceInfoList(set);
    return any;
}

} // namespace

bool RestartNetworkAdapters(void)
{
    return RestartAdaptersMatching(nullptr);
}

bool RestartNetworkAdaptersFor(const std::vector<AppliedMacEntry> &entries)
{
    std::vector<std::wstring> ids;
    ids.reserve(entries.size());
    for (const auto &e : entries) {
        if (!e.kernel_only_sync && !e.device_instance_id.empty())
            ids.push_back(e.device_instance_id);
    }
    if (ids.empty())
        return RestartAdaptersMatching(nullptr);
    return RestartAdaptersMatching(&ids);
}
