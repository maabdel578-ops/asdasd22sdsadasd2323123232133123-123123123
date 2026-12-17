#include "registry.h"

#include <Windows.h>
#include <bcrypt.h>
#include <stdio.h>
#include <strsafe.h>
#include <functional>
#include <string>

#pragma comment(lib, "bcrypt.lib")

namespace {
unsigned int CryptoRandU32()
{
    unsigned int v = 0;
    BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(&v), sizeof(v), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    return v;
}
}

BOOL RegDelnodeRecurse(HKEY hKeyRoot, LPTSTR lpSubKey)
{
    LPTSTR lpEnd;
    LONG lResult;
    DWORD dwSize;
    TCHAR szName[MAX_PATH];
    HKEY hKey;
    FILETIME ftWrite;

    // First, see if we can delete the key without having
    // to recurse.

    lResult = RegDeleteKey(hKeyRoot, lpSubKey);

    if (lResult == ERROR_SUCCESS)
        return TRUE;

    lResult = RegOpenKeyEx(hKeyRoot, lpSubKey, 0, KEY_READ, &hKey);

    if (lResult != ERROR_SUCCESS)
    {
        if (lResult == ERROR_FILE_NOT_FOUND) {
            //printf("Key not found.\n");
            return TRUE;
        }
        else {
            //printf("Error opening key.\n");
            return FALSE;
        }
    }

    // Check for an ending slash and add one if it is missing.

    lpEnd = lpSubKey + lstrlen(lpSubKey);

    if (*(lpEnd - 1) != TEXT('\\'))
    {
        *lpEnd = TEXT('\\');
        lpEnd++;
        *lpEnd = TEXT('\0');
    }

    // Enumerate the keys

    dwSize = MAX_PATH;
    lResult = RegEnumKeyEx(hKey, 0, szName, &dwSize, NULL,
        NULL, NULL, &ftWrite);

    if (lResult == ERROR_SUCCESS)
    {
        do {

            *lpEnd = TEXT('\0');
            StringCchCat(lpSubKey, MAX_PATH * 2, szName);

            if (!RegDelnodeRecurse(hKeyRoot, lpSubKey)) {
                break;
            }

            dwSize = MAX_PATH;

            lResult = RegEnumKeyEx(hKey, 0, szName, &dwSize, NULL,
                NULL, NULL, &ftWrite);

        } while (lResult == ERROR_SUCCESS);
    }

    lpEnd--;
    *lpEnd = TEXT('\0');

    RegCloseKey(hKey);

    // Try again to delete the key.

    lResult = RegDeleteKey(hKeyRoot, lpSubKey);

    if (lResult == ERROR_SUCCESS)
        return TRUE;

    return FALSE;
}

//*************************************************************
//
//  RegDelnode()
//
//  Purpose:    Deletes a registry key and all its subkeys / values.
//
//  Parameters: hKeyRoot    -   Root key
//              lpSubKey    -   SubKey to delete
//
//  Return:     TRUE if successful.
//              FALSE if an error occurs.
//
//*************************************************************

BOOL RegDelnode(HKEY hKeyRoot, LPCTSTR lpSubKey)
{
    TCHAR szDelKey[MAX_PATH * 2];

    StringCchCopy(szDelKey, MAX_PATH * 2, lpSubKey);
    return RegDelnodeRecurse(hKeyRoot, szDelKey);

}

BOOL RegDelValue(HKEY hKeyRoot, LPCTSTR lpSubKey, LPCTSTR lpValueName)
{
    HKEY hKey = NULL;
    if (RegOpenKeyEx(hKeyRoot, lpSubKey, 0, KEY_SET_VALUE | KEY_WOW64_64KEY, &hKey) != ERROR_SUCCESS)
        return FALSE;

    LSTATUS result = RegDeleteValue(hKey, lpValueName);
    RegCloseKey(hKey);

    return (result == ERROR_SUCCESS || result == ERROR_FILE_NOT_FOUND) ? TRUE : FALSE;
}

BOOL RandomizeGUIDStr(HKEY hKeyRoot, LPCTSTR lpSubKey, LPCTSTR lpValueName, bool lowercase=false, bool brackets=true)
{
    HKEY hKey = NULL;
    if (RegOpenKeyEx(hKeyRoot, lpSubKey, 0, KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY, &hKey) != ERROR_SUCCESS)
        return FALSE;

    // Only update if the named value already exists (prevents creating phantom keys)
    DWORD existing_type = 0, existing_size = 0;
    if (RegQueryValueEx(hKey, lpValueName, nullptr, &existing_type, nullptr, &existing_size) != ERROR_SUCCESS ||
        (existing_type != REG_SZ && existing_type != REG_EXPAND_SZ))
    {
        RegCloseKey(hKey);
        return FALSE;
    }

    const wchar_t* char_table = lowercase ? L"0123456789abcdef" : L"0123456789ABCDEF";
    const wchar_t* variant_table = lowercase ? L"89ab" : L"89AB";
    wchar_t random_guid[64] = { 0 };
    wcscpy_s(random_guid, brackets ? L"{XXXXXXXX-XXXX-4XXX-YXXX-XXXXXXXXXXXX}"
                                   : L"XXXXXXXX-XXXX-4XXX-YXXX-XXXXXXXXXXXX");

    const size_t len = wcslen(random_guid);
    for (size_t i = 0; i < len; ++i)
    {
        if (random_guid[i] == L'X')
            random_guid[i] = char_table[CryptoRandU32() % 16];
        else if (random_guid[i] == L'Y')
            random_guid[i] = variant_table[CryptoRandU32() % 4];
    }

    LSTATUS result = RegSetValueEx(hKey, lpValueName, 0, REG_SZ,
        reinterpret_cast<const BYTE*>(random_guid),
        static_cast<DWORD>((len + 1) * sizeof(wchar_t)));

    RegCloseKey(hKey);
    return (result == ERROR_SUCCESS) ? TRUE : FALSE;
}

wchar_t guids_cache[0x1000] = { 0 };
BOOL MutateGUIDStrs(HKEY hKeyRoot, LPCTSTR lpSubKey, LPCTSTR lpValueName, bool lowercase = false)
{
    HKEY hKey = NULL;
    if (RegOpenKeyEx(hKeyRoot, lpSubKey, 0, KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY, &hKey) != ERROR_SUCCESS)
        return FALSE;

    wchar_t char_table[] = L"0123456789ABCDEF";
    if (lowercase)
        wcscpy_s(char_table, L"0123456789abcdef");

    memset(guids_cache, 0, sizeof(guids_cache));
    DWORD value_size = sizeof(guids_cache);
    LSTATUS result = RegGetValue(hKeyRoot, lpSubKey, lpValueName, RRF_RT_REG_SZ, 0, (PVOID)guids_cache, &value_size);
    if (result == ERROR_SUCCESS && value_size >= sizeof(wchar_t))
    {
        const size_t slen = wcsnlen(guids_cache, _countof(guids_cache));
        for (size_t i = 0; i < slen; ++i)
        {
            auto& c = guids_cache[i];
            if (iswxdigit(c))
                c = char_table[CryptoRandU32() % 16];
        }

        result = RegSetValueEx(hKey, lpValueName, 0, REG_SZ,
            reinterpret_cast<const BYTE*>(guids_cache),
            static_cast<DWORD>((slen + 1) * sizeof(wchar_t)));
    }

    RegCloseKey(hKey);
    return (result == ERROR_SUCCESS) ? TRUE : FALSE;
}

void MutateString(wchar_t* buf)
{
    wchar_t old_buf[150] = { 0 };
    wcscpy_s(old_buf, buf);

    for (unsigned int i = 0; i < wcslen(buf); ++i)
    {
        auto& c = buf[i];

        if (c != L'.' && c != L'\\' && c != L'&')
        {
            auto rnd = CryptoRandU32() % 3;
            if (rnd == 0)
                c -= 1;
            else if (rnd == 1)
                c += 1;
        }
    }

    // Mutate string in-place (no stdout leak)
}

BOOL RegMutateStr(HKEY hKeyRoot, LPCTSTR lpSubKey, LPCTSTR lpValueName)
{
    HKEY hKey = NULL;
    if (RegOpenKeyEx(hKeyRoot, lpSubKey, 0, KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY, &hKey) != ERROR_SUCCESS)
        return FALSE;

    wchar_t value_buf[250] = { 0 };
    DWORD value_size = sizeof(value_buf);
    LSTATUS result = RegGetValue(hKeyRoot, lpSubKey, lpValueName, RRF_RT_REG_SZ, 0, (PVOID)value_buf, &value_size);
    if (result == ERROR_SUCCESS && value_size >= sizeof(wchar_t))
    {
        MutateString(value_buf);
        const size_t slen = wcsnlen(value_buf, _countof(value_buf));
        result = RegSetValueEx(hKey, lpValueName, 0, REG_SZ,
            reinterpret_cast<const BYTE*>(value_buf),
            static_cast<DWORD>((slen + 1) * sizeof(wchar_t)));
    }

    RegCloseKey(hKey);
    return (result == ERROR_SUCCESS) ? TRUE : FALSE;
}

BOOL OnRegKeyStrExists(HKEY hKeyRoot, LPCTSTR lpSubKey, LPCTSTR lpValueName, const std::function<void(wchar_t*)>& fn, int depth = 0)
{
    if (!lpSubKey || depth > 16)
        return FALSE;

    HKEY hKey = NULL;
    LSTATUS lResult = RegOpenKeyEx(hKeyRoot, lpSubKey, 0, KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY, &hKey);
    if (lResult != ERROR_SUCCESS)
    {
        if (lResult == ERROR_FILE_NOT_FOUND || lResult == ERROR_PATH_NOT_FOUND)
            return TRUE;
        return FALSE;
    }

    wchar_t value_buf[250] = { 0 };
    DWORD value_size = sizeof(value_buf) - sizeof(wchar_t);
    DWORD value_type = 0;
    if (RegQueryValueExW(hKey, lpValueName, nullptr, &value_type, reinterpret_cast<LPBYTE>(value_buf), &value_size) == ERROR_SUCCESS &&
        (value_type == REG_SZ || value_type == REG_EXPAND_SZ) && value_size > 0)
    {
        value_buf[_countof(value_buf) - 1] = L'\0';
        fn(value_buf);
        const size_t new_len = wcsnlen(value_buf, _countof(value_buf));
        RegSetValueExW(hKey, lpValueName, 0, value_type,
            reinterpret_cast<const BYTE*>(value_buf),
            static_cast<DWORD>((new_len + 1) * sizeof(wchar_t)));
    }

    std::wstring base(lpSubKey);
    if (!base.empty() && base.back() != L'\\')
        base.push_back(L'\\');

    TCHAR szName[MAX_PATH]{};
    DWORD dwSize = MAX_PATH;
    unsigned int cur_reg_index = 0;
    while ((lResult = RegEnumKeyEx(hKey, cur_reg_index++, szName, &dwSize, NULL, NULL, NULL, NULL)) == ERROR_SUCCESS)
    {
        std::wstring child = base + std::wstring(szName, dwSize);
        OnRegKeyStrExists(hKeyRoot, child.c_str(), lpValueName, fn, depth + 1);
        dwSize = MAX_PATH;
    }

    RegCloseKey(hKey);
    return (lResult == ERROR_SUCCESS || lResult == ERROR_NO_MORE_ITEMS) ? TRUE : FALSE;
}

BOOL OnRegKeyBinExists(HKEY hKeyRoot, LPCTSTR lpSubKey, LPCTSTR lpValueName, const std::function<void(unsigned char*, unsigned int)>& fn, int depth = 0)
{
    if (!lpSubKey || depth > 16)
        return FALSE;

    HKEY hKey = NULL;
    LSTATUS lResult = RegOpenKeyEx(hKeyRoot, lpSubKey, 0, KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY, &hKey);
    if (lResult != ERROR_SUCCESS)
    {
        if (lResult == ERROR_FILE_NOT_FOUND || lResult == ERROR_PATH_NOT_FOUND)
            return TRUE;
        return FALSE;
    }

    unsigned char value_buf[0x200] = { 0 };
    DWORD value_size = sizeof(value_buf);
    DWORD value_type = 0;
    if (RegQueryValueExW(hKey, lpValueName, nullptr, &value_type, value_buf, &value_size) == ERROR_SUCCESS &&
        value_type == REG_BINARY && value_size > 0 && value_size <= sizeof(value_buf))
    {
        fn(value_buf, value_size);
        RegSetValueExW(hKey, lpValueName, 0, REG_BINARY, value_buf, value_size);
    }

    std::wstring base(lpSubKey);
    if (!base.empty() && base.back() != L'\\')
        base.push_back(L'\\');

    TCHAR szName[MAX_PATH]{};
    DWORD dwSize = MAX_PATH;
    unsigned int cur_reg_index = 0;
    while ((lResult = RegEnumKeyEx(hKey, cur_reg_index++, szName, &dwSize, NULL, NULL, NULL, NULL)) == ERROR_SUCCESS)
    {
        std::wstring child = base + std::wstring(szName, dwSize);
        OnRegKeyBinExists(hKeyRoot, child.c_str(), lpValueName, fn, depth + 1);
        dwSize = MAX_PATH;
    }

    RegCloseKey(hKey);
    return (lResult == ERROR_SUCCESS || lResult == ERROR_NO_MORE_ITEMS) ? TRUE : FALSE;
}

BOOL DeleteRegKeysRec(HKEY hKeyRoot, LPTSTR lpSubKey, const std::vector<std::wstring>& keys_to_delete)
{
    printf("%ws\n", lpSubKey);

    LPTSTR lpEnd;
    LONG lResult;
    DWORD dwSize;
    TCHAR szName[MAX_PATH];
    HKEY hKey;
    FILETIME ftWrite;

    lResult = RegOpenKeyEx(hKeyRoot, lpSubKey, 0, KEY_ALL_ACCESS, &hKey);

    if (lResult != ERROR_SUCCESS)
    {
        if (wcslen(lpSubKey) > 1)
        {
            if (lResult == ERROR_FILE_NOT_FOUND) {
                //printf("Key not found.\n");
                return TRUE;
            }
            else {
                //printf("Error opening key.\n");
                return FALSE;
            }
        }
        hKey = hKeyRoot;
    }

    // Check if lpSubKey is present
    for (auto& nvm : keys_to_delete)
    {
        auto wstr = std::wstring(lpSubKey);
        if (wstr.find(nvm) != std::wstring::npos)
        {
            RegDelnode(hKeyRoot, lpSubKey);
            break;
        }
    }

    // Check for an ending slash and add one if it is missing.

    lpEnd = lpSubKey + lstrlen(lpSubKey);

    if (lpEnd != lpSubKey)
    {
        if (*(lpEnd - 1) != TEXT('\\'))
        {
            *lpEnd = TEXT('\\');
            lpEnd++;
            *lpEnd = TEXT('\0');
        }
    }


    // Enumerate the keys
    unsigned int cur_reg_index = 0;

    dwSize = MAX_PATH;
    lResult = RegEnumKeyEx(hKey, cur_reg_index++, szName, &dwSize, NULL,
        NULL, NULL, &ftWrite);

    if (lResult == ERROR_SUCCESS)
    {
        do {

            *lpEnd = TEXT('\0');
            StringCchCat(lpSubKey, MAX_PATH * 2, szName);

            DeleteRegKeysRec(hKeyRoot, lpSubKey, keys_to_delete);

            dwSize = MAX_PATH;

            lResult = RegEnumKeyEx(hKey, cur_reg_index++, szName, &dwSize, NULL,
                NULL, NULL, &ftWrite);

        } while (lResult == ERROR_SUCCESS);
    }

    lpEnd--;
    *lpEnd = TEXT('\0');

    RegCloseKey(hKey);


    if (lResult == ERROR_SUCCESS)
        return TRUE;

    return FALSE;
}

std::vector<std::wstring> GetSubKeys(HKEY hKeyRoot)
{
    LONG lResult;
    DWORD dwSize;
    TCHAR szName[MAX_PATH];
    HKEY hKey;
    FILETIME ftWrite;

    lResult = RegOpenKeyEx(hKeyRoot, nullptr, 0, KEY_READ, &hKey);

    if (lResult != ERROR_SUCCESS)
    {
        if (lResult == ERROR_FILE_NOT_FOUND) {
            //printf("Key not found.\n");
            return {};
        }
        else {
            //printf("Error opening key.\n");
            return {};
        }
    }

    // Enumerate the keys
    unsigned int cur_reg_index = 0;

    dwSize = MAX_PATH;
    lResult = RegEnumKeyEx(hKey, cur_reg_index++, szName, &dwSize, NULL,
        NULL, NULL, &ftWrite);

    std::vector<std::wstring> result;
    if (lResult == ERROR_SUCCESS)
    {
        do {

            result.push_back(szName);


            dwSize = MAX_PATH;

            lResult = RegEnumKeyEx(hKey, cur_reg_index++, szName, &dwSize, NULL,
                NULL, NULL, &ftWrite);

        } while (lResult == ERROR_SUCCESS);
    }


    RegCloseKey(hKey);
    return result;
}

// Infinite Spoofer Ripped
wchar_t rec_buf[0x5000] = { 0 };
#define BUF(x) (wcscpy_s(rec_buf, x) ? rec_buf : rec_buf)
void spoof_registry(bool touch_tpm)
{
    RegDelnode(HKEY_CURRENT_USER, L"Software\\Blizzard Entertainment");
    RegDelnode(HKEY_CURRENT_USER, L"Software\\Hex-Rays\\IDA\\History"); RegDelnode(HKEY_CURRENT_USER, L"Software\\Hex-Rays\\IDA\\History64");
    RegDelnode(HKEY_CURRENT_USER, L"Software\\Microsoft\\OneDrive\\Accounts");
    RegDelValue(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\BitBucket", L"LastEnum");
    RegDelnode(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\BitBucket\\Volume");
    RegDelnode(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2");
    RegDelnode(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist");

    // Clean up any bogus NetworkCards\<i>\ServiceName subkeys created by older
    // builds that used RegSetValue instead of RegSetValueEx; never overwrite
    // the ServiceName string value itself because it binds NICs to Tcpip/NDIS.
    for (uint8_t i = 0; i < 32; ++i)
    {
        wchar_t bogus_sub[180] = { 0 };
        wsprintf(bogus_sub, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\NetworkCards\\%i\\ServiceName", i);
        RegDelnode(HKEY_LOCAL_MACHINE, bogus_sub);
    }

    // GPU display class & Control\Video are handled safely by aegis::gpu_spoof::spoof_all_gpus().
    // Never mutate MatchingDeviceId, DriverVersion, or UserModeDriverGUID.

    for (unsigned int i = 0; i < 32; ++i)
    {
        wchar_t reg_path[150] = { 0 };
        wsprintf(reg_path, L"SYSTEM\\ControlSet001\\Control\\Class\\{4d36e972-e325-11ce-bfc1-08002be10318}\\%04i", i);
        RegDelValue(HKEY_LOCAL_MACHINE, reg_path, L"InstallTimeStamp");
    }

    // Hardware Profiles\0001\HwProfileGuid is written cleanly by spoofer/cleaner_parity.
    // Only refresh secondary profile keys (0002..0007) if they already exist, using proper UUID v4.
    for (unsigned int i = 2; i < 8; ++i)
    {
        wchar_t reg_path[150] = { 0 };
        wsprintf(reg_path, L"SYSTEM\\ControlSet001\\Control\\IDConfigDB\\Hardware Profiles\\%04i", i);
        RandomizeGUIDStr(HKEY_LOCAL_MACHINE, reg_path, L"HwProfileGuid", true, true);
    }

    // ComputerHardwareId & ComputerHardwareIds are populated with valid v4 GUIDs by WmiIdentityApply.

    // Control\Video & EDID are handled safely by aegis::gpu_spoof and edid_spoof.

    // Services\monitor\Enum\0 is left intact to preserve PnP monitor binding.

    // Services\mssmbios\Data\SMBiosData is synced directly with live RSMB by WmiIdentityApply().

    // Valid RFC 8415 DUID-LLT (Type 1, Hardware Type Ethernet = 1, 14 bytes total)
    OnRegKeyBinExists(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters", L"Dhcpv6DUID", [&](unsigned char* buf, unsigned int size)
        {
            if (size >= 14) {
                buf[0] = 0x00; buf[1] = 0x01; // DUID-LLT
                buf[2] = 0x00; buf[3] = 0x01; // Hardware type: Ethernet (1)
                for (size_t i = 4; i < 8; i++)
                    buf[i] = static_cast<unsigned char>(CryptoRandU32() & 0xFFu);
                static const unsigned char kOuis[][3] = {
                    {0x00, 0xE0, 0x4C}, {0xBC, 0x5F, 0xF4}, {0x00, 0x1B, 0x21}, {0xA4, 0xBB, 0x6D}
                };
                const auto* oui = kOuis[CryptoRandU32() % 4];
                buf[8] = oui[0]; buf[9] = oui[1]; buf[10] = oui[2];
                for (size_t i = 11; i < size; i++)
                    buf[i] = static_cast<unsigned char>(CryptoRandU32() & 0xFFu);
            } else {
                for (size_t i = 0; i < size; i++)
                    buf[i] = static_cast<unsigned char>(CryptoRandU32() & 0xFFu);
            }
        });

    if (touch_tpm)
    {
        OnRegKeyBinExists(HKEY_LOCAL_MACHINE, L"SYSTEM\\ControlSet001\\Services\\TPM\\WMI", L"WindowsAIKHash", [&](unsigned char* buf, unsigned int size)
            {
                for (size_t i = 0; i < size; i++)
                    buf[i] = static_cast<unsigned char>(CryptoRandU32() & 0xFFu);
            });
    }

    for (unsigned int i = 0; i < 32; ++i)
    {
        wchar_t reg_path[150] = { 0 };
        wsprintf(reg_path, L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e972-e325-11ce-bfc1-08002be10318}\\%04i", i);
        RegDelValue(HKEY_LOCAL_MACHINE, reg_path, L"InstallTimeStamp");
    }

    // MountedDevices is randomized in-place by cleaner_parity::spoof_mounted_devices()

    // Delete all these keys from HKEY_USERS
    std::vector<std::wstring> to_delete;
    to_delete.push_back(L"Blizzard Entertainment");
    to_delete.push_back(L"IDA\\History");
    to_delete.push_back(L"BitBucket\\Volume");
    to_delete.push_back(L"Explorer\\MountPoints2");
    to_delete.push_back(L"Explorer\\UserAssist");

    auto sub_keys = GetSubKeys(HKEY_USERS);
    for (auto& sub : sub_keys)
    {     
        RegDelnode(HKEY_USERS, (sub + L"\\Software\\Blizzard Entertainment").c_str());
        RegDelnode(HKEY_USERS, (sub + L"\\Software\\Hex-Rays\\IDA\\History").c_str());
        RegDelnode(HKEY_USERS, (sub + L"\\Software\\Hex-Rays\\IDA\\History64").c_str());
        RegDelnode(HKEY_USERS, (sub + L"\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\BitBucket\\Volume").c_str());
        RegDelnode(HKEY_USERS, (sub + L"\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2").c_str());
        RegDelnode(HKEY_USERS, (sub + L"\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist").c_str());
    }

}
   