// src/gpu_spoof.hpp — Vendor-aware, driver-refresh-safe permanent multi-GPU spoofing
//
// The display stack is the one place on Windows where a wrong-typed registry
// value does not merely look wrong: dxgkrnl and the miniport read these values
// during adapter start, so a value whose type or byte length no longer matches
// what the loader expects turns a "scan for hardware changes" into a bugcheck.
// On a machine with no iGPU there is no second display path to fall back to,
// which is why the crash shows up as CRITICAL_PROCESS_DIED (0xEF) on exactly
// those boxes: csrss loses its only display device and the session dies.
//
// Every write here therefore preserves the value contract:
//   * REG_SZ / REG_EXPAND_SZ stay strings, NUL-terminated, same type.
//   * REG_BINARY stays REG_BINARY and keeps its exact byte length; a UTF-16LE
//     payload is padded/truncated inside that length instead of resized.
//   * values in a shape the loader cannot parse are deleted, never rewritten.
//     Absence is a state Windows repairs on the next adapter start; a corrupt
//     value is a state Windows does not survive.
#pragma once

#include <Windows.h>
#include <bcrypt.h>
#include <setupapi.h>
#include <cfgmgr32.h>
#include <devguid.h>
#include <shlobj.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <functional>
#include <string>
#include <vector>

#include "obf.hpp"

#pragma comment(lib, "setupapi.lib")
#pragma comment(lib, "cfgmgr32.lib")
#pragma comment(lib, "bcrypt.lib")

namespace aegis::gpu_spoof
{
	enum class GpuVendor
	{
		Unknown,
		Nvidia,
		Amd,
		Intel
	};

	namespace detail
	{
		inline void csprng(void* buf, size_t len)
		{
			if (!buf || len == 0) return;
			BCryptGenRandom(nullptr, static_cast<PUCHAR>(buf), static_cast<ULONG>(len),
				BCRYPT_USE_SYSTEM_PREFERRED_RNG);
		}

		inline uint32_t rand_u32()
		{
			uint32_t v = 0;
			csprng(&v, sizeof(v));
			return v;
		}

		inline std::wstring make_guid(bool braces, bool upper)
		{
			GUID g{};
			csprng(&g, sizeof(g));
			g.Data3 = static_cast<unsigned short>((g.Data3 & 0x0FFF) | 0x4000);
			g.Data4[0] = static_cast<unsigned char>((g.Data4[0] & 0x3F) | 0x80);

			wchar_t buf[64]{};
			const wchar_t* fmt = braces
				? (upper ? L"{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}"
				         : L"{%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x}")
				: (upper ? L"%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X"
				         : L"%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x");

			swprintf_s(buf, fmt,
				g.Data1, g.Data2, g.Data3,
				g.Data4[0], g.Data4[1], g.Data4[2], g.Data4[3],
				g.Data4[4], g.Data4[5], g.Data4[6], g.Data4[7]);
			return buf;
		}

		inline std::vector<std::wstring> enum_subkeys(HKEY root, const std::wstring& subkey)
		{
			std::vector<std::wstring> out;
			HKEY hk = nullptr;
			if (RegOpenKeyExW(root, subkey.c_str(), 0, KEY_ENUMERATE_SUB_KEYS | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS)
				return out;
			wchar_t name[256]{};
			for (DWORD i = 0; ; ++i)
			{
				DWORD len = 256;
				if (RegEnumKeyExW(hk, i, name, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS)
					break;
				out.emplace_back(name, len);
			}
			RegCloseKey(hk);
			return out;
		}

		// Raw value access. Everything below works from the exact bytes and the
		// exact type, because guessing either one is what breaks the loader.
		inline bool reg_query_raw(HKEY hk, const wchar_t* val, DWORD& type, std::vector<BYTE>& data)
		{
			DWORD sz = 0;
			type = REG_NONE;
			data.clear();
			if (RegQueryValueExW(hk, val, nullptr, &type, nullptr, &sz) != ERROR_SUCCESS)
				return false;
			if (sz == 0)
				return true;
			if (sz > 64 * 1024)
				return false;
			data.assign(sz, 0);
			DWORD got = sz;
			if (RegQueryValueExW(hk, val, nullptr, &type, data.data(), &got) != ERROR_SUCCESS)
			{
				data.clear();
				return false;
			}
			data.resize(got);
			return true;
		}

		inline bool reg_write_raw(HKEY hk, const wchar_t* val, DWORD type, const void* data, DWORD cb)
		{
			return RegSetValueExW(hk, val, 0, type,
				static_cast<const BYTE*>(data), cb) == ERROR_SUCCESS;
		}

		inline bool decode_utf16(const std::vector<BYTE>& raw, std::wstring& out)
		{
			out.clear();
			if (raw.size() < 2 || (raw.size() & 1) != 0)
				return false;
			out.assign(reinterpret_cast<const wchar_t*>(raw.data()),
				raw.size() / sizeof(wchar_t));
			while (!out.empty() && out.back() == L'\0')
				out.pop_back();
			return !out.empty();
		}

		inline bool reg_read_str_or_bin(HKEY hk, const wchar_t* val, std::wstring& out, DWORD& out_type)
		{
			std::vector<BYTE> raw;
			DWORD type = REG_NONE;
			if (!reg_query_raw(hk, val, type, raw))
				return false;
			if (type != REG_SZ && type != REG_EXPAND_SZ && type != REG_BINARY)
				return false;
			if (!decode_utf16(raw, out))
				return false;
			out_type = type;
			return true;
		}

		inline bool reg_write_str_or_bin(HKEY hk, const wchar_t* val, DWORD type, const std::wstring& data)
		{
			DWORD cb = static_cast<DWORD>((data.size() + 1) * sizeof(wchar_t));
			return reg_write_raw(hk, val, type, data.c_str(), cb);
		}

		inline bool reg_read_sz(HKEY hk, const wchar_t* val, std::wstring& out)
		{
			DWORD t = 0;
			return reg_read_str_or_bin(hk, val, out, t) && (t == REG_SZ || t == REG_EXPAND_SZ);
		}

		inline bool reg_write_sz(HKEY hk, const wchar_t* val, const std::wstring& data)
		{
			return reg_write_str_or_bin(hk, val, REG_SZ, data);
		}

		// UTF-16LE payload of an exact byte length. A REG_BINARY BiosString is
		// a length-bounded buffer, not a C string: the size is the contract.
		inline std::vector<BYTE> utf16_fixed(const std::wstring& s, size_t byte_len)
		{
			std::vector<BYTE> out(byte_len, 0);
			if (byte_len < sizeof(wchar_t))
				return out;
			const size_t max_chars = byte_len / sizeof(wchar_t);
			const size_t n = (std::min)(s.size(), max_chars);
			if (n)
				memcpy(out.data(), s.data(), n * sizeof(wchar_t));
			return out;
		}

		inline std::wstring to_upper(std::wstring s)
		{
			for (wchar_t& c : s)
				c = static_cast<wchar_t>(towupper(c));
			return s;
		}

		inline GpuVendor detect_vendor(HKEY hk)
		{
			std::wstring match_id, prov;
			reg_read_sz(hk, L"MatchingDeviceId", match_id);
			reg_read_sz(hk, L"ProviderName", prov);
			std::wstring m = to_upper(match_id);
			std::wstring p = to_upper(prov);

			if (m.find(L"VEN_10DE") != std::wstring::npos || p.find(L"NVIDIA") != std::wstring::npos)
				return GpuVendor::Nvidia;
			if (m.find(L"VEN_1002") != std::wstring::npos || p.find(L"AMD") != std::wstring::npos ||
				p.find(L"ADVANCED MICRO DEVICES") != std::wstring::npos)
				return GpuVendor::Amd;
			if (m.find(L"VEN_8086") != std::wstring::npos || p.find(L"INTEL") != std::wstring::npos)
				return GpuVendor::Intel;
			return GpuVendor::Unknown;
		}

		inline std::wstring make_vendor_vbios(GpuVendor v, const std::wstring& orig)
		{
			wchar_t buf[96]{};
			switch (v)
			{
			case GpuVendor::Nvidia:
			{
				uint32_t maj = 90 + (rand_u32() % 7);
				uint32_t min = rand_u32() % 100;
				uint32_t b1  = rand_u32() % 256;
				uint32_t b2  = rand_u32() % 256;
				uint32_t b3  = rand_u32() % 256;
				swprintf_s(buf, L"Version %02u.%02u.%02X.%02X.%02X", maj, min, b1, b2, b3);
				return buf;
			}
			case GpuVendor::Amd:
			{
				if (orig.find(L"113-") == 0)
				{
					swprintf_s(buf, L"113-D%06u-%03u", 100000u + (rand_u32() % 899999u), 100u + (rand_u32() % 99u));
				}
				else
				{
					swprintf_s(buf, L"017.%03u.000.%03u.%06u",
						1u + (rand_u32() % 99u),
						1u + (rand_u32() % 99u),
						rand_u32() % 1000000u);
				}
				return buf;
			}
			case GpuVendor::Intel:
			{
				swprintf_s(buf, L"10.%u.%04u", 1u + (rand_u32() % 9u), 1000u + (rand_u32() % 8999u));
				return buf;
			}
			default:
			{
				if (orig.empty()) return L"";
				std::wstring out = orig;
				for (wchar_t& c : out)
				{
					if (c >= L'0' && c <= L'9') c = static_cast<wchar_t>(L'0' + (rand_u32() % 10));
					else if (c >= L'A' && c <= L'F') c = static_cast<wchar_t>(L'A' + (rand_u32() % 6));
				}
				return out;
			}
			}
		}

		inline bool is_display_pci_instance(const std::wstring& inst_key)
		{
			HKEY hk = nullptr;
			if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, inst_key.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS)
				return false;
			std::wstring cls_guid;
			bool ok = reg_read_sz(hk, L"ClassGUID", cls_guid) &&
				_wcsicmp(cls_guid.c_str(), L"{4d36e968-e325-11ce-bfc1-08002be10318}") == 0;
			RegCloseKey(hk);
			return ok;
		}

		// A BiosString that is not a well-formed UTF-16 payload (wrong type,
		// odd byte count, absurd size) is removed. The display stack rewrites
		// the value from the adapter on the next start, so absence self-heals;
		// a malformed value is what the miniport chokes on.
		inline void repair_bios_string(HKEY hk, int& repaired)
		{
			DWORD type = REG_NONE;
			std::vector<BYTE> raw;
			if (!reg_query_raw(hk, L"HardwareInformation.BiosString", type, raw))
				return;

			bool bad = false;
			if (type == REG_BINARY)
				bad = (raw.size() < 2 || raw.size() > 512 || (raw.size() & 1) != 0);
			else if (type == REG_SZ || type == REG_EXPAND_SZ)
				bad = (raw.size() < 2 || raw.size() > 1024 || (raw.size() & 1) != 0);
			else
				bad = true;

			if (bad && RegDeleteValueW(hk, L"HardwareInformation.BiosString") == ERROR_SUCCESS)
				++repaired;
		}

		// Writes a spoofed VBIOS string without changing the value contract.
		// Returns true only when the value is still the same type and, for
		// REG_BINARY, still the same byte length after the write.
		inline bool write_bios_string(HKEY hk, const std::wstring& spoofed)
		{
			if (spoofed.empty())
				return false;

			DWORD type = REG_NONE;
			std::vector<BYTE> raw;
			if (!reg_query_raw(hk, L"HardwareInformation.BiosString", type, raw))
				return false;

			if (type == REG_BINARY)
			{
				if (raw.size() < 2 || raw.size() > 512 || (raw.size() & 1) != 0)
					return false;
				std::vector<BYTE> out = utf16_fixed(spoofed, raw.size());
				if (!reg_write_raw(hk, L"HardwareInformation.BiosString", REG_BINARY,
						out.data(), static_cast<DWORD>(out.size())))
					return false;

				DWORD chk_type = REG_NONE;
				std::vector<BYTE> chk;
				return reg_query_raw(hk, L"HardwareInformation.BiosString", chk_type, chk) &&
					chk_type == REG_BINARY && chk.size() == raw.size();
			}

			if (type == REG_SZ || type == REG_EXPAND_SZ)
			{
				const DWORD cb = static_cast<DWORD>((spoofed.size() + 1) * sizeof(wchar_t));
				if (cb > 1024)
					return false;
				if (!reg_write_raw(hk, L"HardwareInformation.BiosString", type,
						spoofed.c_str(), cb))
					return false;

				DWORD chk_type = REG_NONE;
				std::vector<BYTE> chk;
				return reg_query_raw(hk, L"HardwareInformation.BiosString", chk_type, chk) &&
					chk_type == type;
			}

			// Unknown type: leave it alone. Guessing a type here is how the
			// loader ends up reading bytes it never wrote.
			return false;
		}

		inline bool guid_from_string(const std::wstring& s, GUID& g)
		{
			unsigned int d1 = 0, d2 = 0, d3 = 0;
			unsigned int b[8]{};
			const wchar_t* p = s.c_str();
			if (*p == L'{') ++p;
			if (swscanf_s(p, L"%8x-%4x-%4x-%2x%2x-%2x%2x%2x%2x%2x%2x",
					&d1, &d2, &d3,
					&b[0], &b[1], &b[2], &b[3], &b[4], &b[5], &b[6], &b[7]) != 11)
				return false;
			g.Data1 = d1;
			g.Data2 = static_cast<unsigned short>(d2);
			g.Data3 = static_cast<unsigned short>(d3);
			for (int i = 0; i < 8; ++i)
				g.Data4[i] = static_cast<unsigned char>(b[i]);
			return true;
		}

		// Saved display topologies store SetId as a 16-byte binary GUID. An
		// older build wrote it as a REG_SZ GUID, which the topology loader does
		// not parse: during a driver refresh that mismatch is a 0xEF on a
		// single-adapter machine. Convert the string form back to binary.
		inline void repair_set_id(HKEY hk, int& repaired)
		{
			DWORD type = REG_NONE;
			std::vector<BYTE> raw;
			if (!reg_query_raw(hk, L"SetId", type, raw))
				return;
			if (type != REG_SZ && type != REG_EXPAND_SZ)
				return;
			std::wstring s;
			if (!decode_utf16(raw, s))
				return;
			GUID g{};
			if (!guid_from_string(s, g))
				return;
			if (reg_write_raw(hk, L"SetId", REG_BINARY, &g, sizeof(g)))
				++repaired;
		}

		// Rotates an opaque topology id in place. Same type, same byte length.
		inline bool rotate_set_id(HKEY hk, bool& changed)
		{
			changed = false;
			DWORD type = REG_NONE;
			std::vector<BYTE> raw;
			if (!reg_query_raw(hk, L"SetId", type, raw))
				return false;

			if (type == REG_BINARY && (raw.size() == 16 || raw.size() == 20))
			{
				std::vector<BYTE> out(raw.size());
				csprng(out.data(), out.size());
				changed = reg_write_raw(hk, L"SetId", REG_BINARY,
					out.data(), static_cast<DWORD>(out.size()));
				return changed;
			}
			if (type == REG_SZ || type == REG_EXPAND_SZ)
			{
				const std::wstring g = make_guid(true, true);
				const DWORD cb = static_cast<DWORD>((g.size() + 1) * sizeof(wchar_t));
				changed = reg_write_raw(hk, L"SetId", type, g.c_str(), cb);
				return changed;
			}
			return false;
		}

		// Bounded recursive visit. Configuration and Connectivity nest three
		// levels ({GUID}\00\00); the depth cap keeps a damaged tree from
		// turning into an unbounded walk.
		inline void walk_key(HKEY hk, int depth, const std::function<void(HKEY)>& visitor)
		{
			visitor(hk);
			if (depth <= 0)
				return;
			wchar_t name[256]{};
			for (DWORD i = 0; ; ++i)
			{
				DWORD len = 256;
				if (RegEnumKeyExW(hk, i, name, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS)
					break;
				HKEY child = nullptr;
				if (RegOpenKeyExW(hk, name, 0,
						KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY, &child) == ERROR_SUCCESS)
				{
					walk_key(child, depth - 1, visitor);
					RegCloseKey(child);
				}
			}
		}

		inline void clean_gpu_vendor_caches()
		{
			wchar_t* local_app = nullptr;
			if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &local_app)) && local_app)
			{
				std::filesystem::path la(local_app);
				CoTaskMemFree(local_app);
				std::error_code ec;
				std::filesystem::remove_all(la / L"NVIDIA" / L"DXCache", ec);
				std::filesystem::remove_all(la / L"NVIDIA" / L"GLCache", ec);
				std::filesystem::remove_all(la / L"NVIDIA Corporation" / L"NV_Cache", ec);
				std::filesystem::remove_all(la / L"AMD" / L"DxCache", ec);
				std::filesystem::remove_all(la / L"AMD" / L"GLCache", ec);
				std::filesystem::remove_all(la / L"AMD" / L"VkCache", ec);
				std::filesystem::remove_all(la / L"Intel" / L"ShaderCache", ec);
				std::filesystem::remove_all(la / L"Intel" / L"DXCache", ec);
				std::filesystem::remove_all(la / L"Intel" / L"GCC", ec);
				std::filesystem::remove_all(la / L"Intel" / L"Arc Control", ec);
				std::filesystem::remove_all(la / L"Intel" / L"GraphicsCommandCenter", ec);
				std::filesystem::remove_all(la / L"NVIDIA" / L"PerDriverVersion" / L"DXCache", ec);
				std::filesystem::remove_all(la / L"NVIDIA" / L"PerDriverVersion" / L"GLCache", ec);
			}
			wchar_t* roaming_app = nullptr;
			if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_RoamingAppData, 0, nullptr, &roaming_app)) && roaming_app)
			{
				std::filesystem::path ra(roaming_app);
				CoTaskMemFree(roaming_app);
				std::error_code ec;
				std::filesystem::remove_all(ra / L"NVIDIA" / L"ComputeCache", ec);
			}
			wchar_t* prog_data = nullptr;
			if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_ProgramData, 0, nullptr, &prog_data)) && prog_data)
			{
				std::filesystem::path pd(prog_data);
				CoTaskMemFree(prog_data);
				std::error_code ec;
				std::filesystem::remove_all(pd / L"NVIDIA Corporation" / L"NvTelemetry", ec);
				std::filesystem::remove_all(pd / L"NVIDIA Corporation" / L"NV_Cache", ec);
				std::filesystem::remove(pd / L"NVIDIA Corporation" / L"Drs" / L"nvAppTimestamps", ec);
				std::filesystem::remove_all(pd / L"Intel" / L"ShaderCache", ec);
			}
			RegDeleteTreeW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\NVIDIA Corporation\\Global\\FTS");
			RegDeleteTreeW(HKEY_CURRENT_USER, L"SOFTWARE\\NVIDIA Corporation\\Global\\DXCache");
		}
	} // namespace detail

	struct GpuSpoofReport
	{
		int adapters_found = 0;
		int video_ids_rotated = 0;
		int bios_strings_spoofed = 0;
		int set_ids_rotated = 0;
		int values_repaired = 0;
		bool sole_display_adapter = false;
		int adapters_restarted = 0; // never bounced; kept for the caller's log line
	};

	inline GpuSpoofReport spoof_all_gpus(bool restart_adapters = true)
	{
		GpuSpoofReport rep{};

		// ------------------------------------------------------------------
		// 1. PCI display adapters: AOCID is a DWORD. Any other shape means the
		//    value was damaged by an older build, so it is dropped rather than
		//    overwritten with an incompatible width.
		// ------------------------------------------------------------------
		const std::wstring pci_root = NYX_OBFW(L"SYSTEM\\CurrentControlSet\\Enum\\PCI");
		/* Values the display stack reads while it starts an adapter only move
		 * when a second adapter can carry the session. A laptop panel hangs off
		 * the only adapter there is, and that is the machine class that ended up
		 * with a disabled display. */
		int display_adapters = 0;
		for (const auto& dev : detail::enum_subkeys(HKEY_LOCAL_MACHINE, pci_root))
			for (const auto& inst : detail::enum_subkeys(HKEY_LOCAL_MACHINE, pci_root + L"\\" + dev))
				if (detail::is_display_pci_instance(pci_root + L"\\" + dev + L"\\" + inst))
					++display_adapters;
		for (const auto& dev : detail::enum_subkeys(HKEY_LOCAL_MACHINE, pci_root))
		{
			for (const auto& inst : detail::enum_subkeys(HKEY_LOCAL_MACHINE, pci_root + L"\\" + dev))
			{
				const std::wstring inst_key = pci_root + L"\\" + dev + L"\\" + inst;
				if (!detail::is_display_pci_instance(inst_key))
					continue;

				++rep.adapters_found;

				const std::wstring dp = inst_key + L"\\Device Parameters";
				HKEY hk = nullptr;
				if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, dp.c_str(), 0,
						KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY, &hk) == ERROR_SUCCESS)
				{
					DWORD type = REG_NONE;
					std::vector<BYTE> raw;
					if (detail::reg_query_raw(hk, L"AOCID", type, raw))
					{
						if (type != REG_DWORD || raw.size() != sizeof(DWORD))
						{
							if (RegDeleteValueW(hk, L"AOCID") == ERROR_SUCCESS)
								++rep.values_repaired;
						}
						else if (display_adapters > 1)
						{
							DWORD v = detail::rand_u32();
							if (detail::reg_write_raw(hk, L"AOCID", REG_DWORD, &v, sizeof(v)))
								++rep.video_ids_rotated;
						}
					}
					RegCloseKey(hk);
				}
			}
		}
		// One adapter means there is no iGPU to carry the session if the
		// discrete adapter fails to start; topology rotation is skipped there.
		rep.sole_display_adapter = (rep.adapters_found <= 1);

		// ------------------------------------------------------------------
		// 2. Display class VBIOS strings. Driver-binding values (MatchingDeviceId,
		//    DriverVersion, UserModeDriverGUID, InfPath, ProviderName,
		//    InstalledDisplayDrivers) are never touched.
		// ------------------------------------------------------------------
		const std::wstring disp_class = NYX_OBFW(
			L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}");
		for (const auto& sub : detail::enum_subkeys(HKEY_LOCAL_MACHINE, disp_class))
		{
			if (sub.size() != 4 || !iswdigit(sub[0]))
				continue;

			HKEY hk = nullptr;
			if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, (disp_class + L"\\" + sub).c_str(), 0,
					KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY, &hk) == ERROR_SUCCESS)
			{
				GpuVendor vendor = detail::detect_vendor(hk);
				std::wstring orig_bios;
				DWORD val_type = REG_SZ;
				const bool have = detail::reg_read_str_or_bin(hk, L"HardwareInformation.BiosString", orig_bios, val_type);

				detail::repair_bios_string(hk, rep.values_repaired);

				if (have)
				{
					std::wstring spoofed_bios = detail::make_vendor_vbios(vendor, orig_bios);
					if (detail::write_bios_string(hk, spoofed_bios))
						++rep.bios_strings_spoofed;
				}
				RegCloseKey(hk);
			}
		}

		// Control\Video survives a driver uninstall, so it is the value a
		// freshly reinstalled miniport reads on the next adapter start. Same
		// contract-preserving write as the class key.
		const std::wstring video_root = NYX_OBFW(L"SYSTEM\\CurrentControlSet\\Control\\Video");
		for (const auto& vid_guid : detail::enum_subkeys(HKEY_LOCAL_MACHINE, video_root))
		{
			for (const auto& child : detail::enum_subkeys(HKEY_LOCAL_MACHINE, video_root + L"\\" + vid_guid))
			{
				if (child.size() != 4 || !iswdigit(child[0]))
					continue;
				HKEY hk = nullptr;
				if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, (video_root + L"\\" + vid_guid + L"\\" + child).c_str(), 0,
						KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY, &hk) == ERROR_SUCCESS)
				{
					GpuVendor vendor = detail::detect_vendor(hk);
					std::wstring orig_bios;
					DWORD val_type = REG_SZ;
					const bool have = detail::reg_read_str_or_bin(hk, L"HardwareInformation.BiosString", orig_bios, val_type);

					detail::repair_bios_string(hk, rep.values_repaired);

					if (have)
					{
						std::wstring spoofed_bios = detail::make_vendor_vbios(vendor, orig_bios);
						if (detail::write_bios_string(hk, spoofed_bios))
							++rep.bios_strings_spoofed;
					}
					RegCloseKey(hk);
				}
			}
		}

		// ------------------------------------------------------------------
		// 3. GraphicsDrivers topology ids. Repair always; rotate only when
		//    there is a second display adapter to keep the session alive if the
		//    topology is rebuilt at the next adapter start.
		// ------------------------------------------------------------------
		for (const wchar_t* gd_sub : {
			L"SYSTEM\\CurrentControlSet\\Control\\GraphicsDrivers\\Configuration",
			L"SYSTEM\\CurrentControlSet\\Control\\GraphicsDrivers\\Connectivity" })
		{
			HKEY root = nullptr;
			if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, gd_sub, 0,
					KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_ENUMERATE_SUB_KEYS | KEY_WOW64_64KEY, &root) != ERROR_SUCCESS)
				continue;

			detail::walk_key(root, 3, [&](HKEY hk)
			{
				detail::repair_set_id(hk, rep.values_repaired);
				/* SetId is never rotated any more. It names a saved topology, and
				 * moving it while the adapter that owns it is live is exactly what
				 * leaves a display device in a problem state until it is removed in
				 * Device Manager and rescanned. */
			});
			RegCloseKey(root);
		}

		// ------------------------------------------------------------------
		// 4. Vendor shader and telemetry caches.
		// ------------------------------------------------------------------
		detail::clean_gpu_vendor_caches();

		// ------------------------------------------------------------------
		// 5. The live WDDM/DWM session is left alone. A prop-change restart on
		//    a single-adapter machine is the other way to drop the session, and
		//    there is no identity value in bouncing the adapter.
		// ------------------------------------------------------------------
		(void)restart_adapters;
		rep.adapters_restarted = 0;

		return rep;
	}

	/* Display devnodes that are present but not running. A panel whose EDID no
	 * longer parses lands here, and Windows reports the adapter as disabled. */
	inline int display_devices_broken()
	{
		int broken = 0;
		HDEVINFO set = SetupDiGetClassDevsW(&GUID_DEVCLASS_DISPLAY, nullptr, nullptr, DIGCF_PRESENT);
		if (set == INVALID_HANDLE_VALUE)
			return 0;
		SP_DEVINFO_DATA dev{};
		dev.cbSize = sizeof(dev);
		for (DWORD i = 0; SetupDiEnumDeviceInfo(set, i, &dev); ++i)
		{
			ULONG status = 0, problem = 0;
			if (CM_Get_DevNode_Status(&status, &problem, dev.DevInst, 0) == CR_SUCCESS &&
				((status & DN_HAS_PROBLEM) || !(status & DN_DRIVER_LOADED)))
				++broken;
		}
		SetupDiDestroyDeviceInfoList(set);
		return broken;
	}

	/* The same repair Device Manager does by hand: drop the saved topology so
	 * Windows rebuilds it, then run a hardware scan. No adapter is stopped or
	 * restarted by this process, so a single-adapter machine cannot lose its
	 * only display path while the repair runs. */
	inline bool repair_display_stack()
	{
		RegDeleteTreeW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\GraphicsDrivers\\Configuration");
		RegDeleteTreeW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\GraphicsDrivers\\Connectivity");
		wchar_t sys[MAX_PATH]{};
		if (!GetSystemDirectoryW(sys, MAX_PATH))
			return false;
		std::wstring args = L"\"" + std::wstring(sys) + L"\\pnputil.exe\" /scan-devices";
		STARTUPINFOW si{};
		si.cb = sizeof(si);
		PROCESS_INFORMATION pi{};
		if (!CreateProcessW(nullptr, args.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
			nullptr, nullptr, &si, &pi))
			return false;
		WaitForSingleObject(pi.hProcess, 20000);
		CloseHandle(pi.hProcess);
		CloseHandle(pi.hThread);
		return true;
	}
} // namespace aegis::gpu_spoof
