#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <Windows.h>
#include <objbase.h>
#include <shellapi.h>
#include <dwmapi.h>
#include <d3d11.h>
#include <dxgi1_2.h>
#include <dcomp.h>
#include <tchar.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "imgui.h"
#include "imgui_impl_win32.h"
#include "imgui_impl_dx11.h"

#include "spoofer.h"
#include "usermode.h"
#include "cleaner_parity.hpp"
#include "enhancements.hpp"
#include "profile_store.hpp"
#include "i18n.hpp"
#include "theme.hpp"

#pragma comment(lib, "d3d11.lib")
#pragma comment(lib, "dxgi.lib")

extern IMGUI_IMPL_API LRESULT ImGui_ImplWin32_WndProcHandler(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam);

namespace {

ID3D11Device*           g_pd3dDevice = nullptr;
ID3D11DeviceContext*    g_pd3dDeviceContext = nullptr;
IDXGISwapChain*         g_pSwapChain = nullptr;
IDXGISwapChain1*        g_pSwapChain1 = nullptr;
IDCompositionDevice*    g_pDCompDevice = nullptr;
IDCompositionTarget*    g_pDCompTarget = nullptr;
IDCompositionVisual*    g_pDCompVisual = nullptr;
ID3D11RenderTargetView* g_mainRenderTargetView = nullptr;
UINT                    g_ResizeWidth = 0;
UINT                    g_ResizeHeight = 0;
bool                    g_glass_composited = false;

// Tracks detached worker threads so the window cannot destroy AppState while a
// spoof/clean/scan thread is still writing logs or status.
std::atomic<int> g_workers{0};
struct WorkerGuard {
    WorkerGuard() { g_workers.fetch_add(1); }
    ~WorkerGuard() { g_workers.fetch_sub(1); }
};

std::string LocalTimeStamp(bool compact) {
    SYSTEMTIME st{};
    GetLocalTime(&st);
    char buf[32]{};
    if (compact)
        std::snprintf(buf, sizeof(buf), "%04u%02u%02u_%02u%02u%02u",
                      st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    else
        std::snprintf(buf, sizeof(buf), "%02u:%02u:%02u",
                      st.wHour, st.wMinute, st.wSecond);
    return buf;
}

// Rounded status chip for table cells; keeps status readable at a glance.
void StatusPill(const char* text, const ImVec4& col) {
    const ImVec2 ts = ImGui::CalcTextSize(text);
    const float pad_x = 9.0f, pad_y = 3.0f;
    const ImVec2 p = ImGui::GetCursorScreenPos();
    const ImVec2 sz(ts.x + pad_x * 2.0f, ts.y + pad_y * 2.0f);
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const ImU32 bg = ImColor(col.x, col.y, col.z, 0.16f);
    const ImU32 bd = ImColor(col.x, col.y, col.z, 0.65f);
    dl->AddRectFilled(p, ImVec2(p.x + sz.x, p.y + sz.y), bg, sz.y * 0.5f);
    dl->AddRect(p, ImVec2(p.x + sz.x, p.y + sz.y), bd, sz.y * 0.5f, 0, 1.0f);
    dl->AddText(ImVec2(p.x + pad_x, p.y + pad_y), ImColor(col.x, col.y, col.z, 1.0f), text);
    ImGui::Dummy(sz);
}

bool LineLooksGood(const std::string& line) {
    static const char* kGood[] = {
        "[+]", "finished", "verified", "passed", "succeeded",
        "clean", "ready", "restored", "removed"
    };
    for (const char* k : kGood) {
        if (line.find(k) != std::string::npos) return true;
    }
    return false;
}

bool LineLooksBad(const std::string& line) {
    static const char* kBad[] = {
        "[!]", "[-]", "fail", "error", "exception", "mismatch",
        "warning", "warn", "leak", "blocked", "aborted", "denied",
        "could not", "unable", "partial", "rejected", "not found"
    };
    for (const char* k : kBad) {
        if (line.find(k) != std::string::npos) return true;
    }
    return false;
}

bool LineLooksWarn(const std::string& line) {
    static const char* kWarn[] = {
        "[!]", "warning", "warn", "mismatch", "partial",
        "could not", "unable", "not found"
    };
    for (const char* k : kWarn) {
        if (line.find(k) != std::string::npos) return true;
    }
    return false;
}

// Green for clean lines, red for failures/leaks, amber for advisories, cool tint for progress.
ImVec4 LogLineColor(const std::string& line, const theme::Palette& pal) {
    if (line.find("[-]") != std::string::npos || line.find("fail") != std::string::npos ||
        line.find("error") != std::string::npos || line.find("exception") != std::string::npos ||
        line.find("leak") != std::string::npos || line.find("blocked") != std::string::npos ||
        line.find("aborted") != std::string::npos || line.find("denied") != std::string::npos ||
        line.find("rejected") != std::string::npos)
        return pal.bad;
    if (LineLooksWarn(line)) return pal.warn;
    if (LineLooksGood(line)) return pal.ok;
    if (line.find("[*]") != std::string::npos) return pal.info;
    return pal.text;
}

std::wstring AppDataDir() {
    wchar_t la[MAX_PATH]{};
    DWORD len = GetEnvironmentVariableW(L"LOCALAPPDATA", la, MAX_PATH);
    std::wstring dir = (len > 0 && len < MAX_PATH) ? std::wstring(la) : L".";
    dir += L"\\QizenSpoofer";
    CreateDirectoryW(dir.c_str(), nullptr);
    return dir;
}

void ApplyWindowGlassBackdrop(HWND hwnd) {
    HMODULE dwm = LoadLibraryW(L"dwmapi.dll");
    if (dwm) {
        using FnDwmSetAttr = HRESULT(WINAPI*)(HWND, DWORD, LPCVOID, DWORD);
        using FnDwmExtend  = HRESULT(WINAPI*)(HWND, const MARGINS*);
        auto pSetAttr = reinterpret_cast<FnDwmSetAttr>(GetProcAddress(dwm, "DwmSetWindowAttribute"));
        auto pExtend  = reinterpret_cast<FnDwmExtend>(GetProcAddress(dwm, "DwmExtendFrameIntoClientArea"));
        if (pSetAttr) {
            BOOL dark = TRUE;
            pSetAttr(hwnd, 20 /*DWMWA_USE_IMMERSIVE_DARK_MODE*/, &dark, sizeof(dark));
            int corner = 2 /*DWMWCP_ROUND*/;
            pSetAttr(hwnd, 33 /*DWMWA_WINDOW_CORNER_PREFERENCE*/, &corner, sizeof(corner));
            COLORREF borderCol = RGB(130, 140, 156);
            pSetAttr(hwnd, 34 /*DWMWA_BORDER_COLOR*/, &borderCol, sizeof(borderCol));

            // DWMSBT_TRANSIENTWINDOW (3) enables frosted Acrylic blur on Windows 11.
            int backdrop = 3;
            if (FAILED(pSetAttr(hwnd, 38 /*DWMWA_SYSTEMBACKDROP_TYPE*/, &backdrop, sizeof(backdrop)))) {
                HMODULE u32 = GetModuleHandleW(L"user32.dll");
                if (u32) {
                    struct AccentPolicy { int state; int flags; DWORD color; int anim; };
                    struct WinCompAttrData { int attr; PVOID data; SIZE_T size; };
                    using FnSetWca = BOOL(WINAPI*)(HWND, WinCompAttrData*);
                    if (auto pWca = reinterpret_cast<FnSetWca>(GetProcAddress(u32, "SetWindowCompositionAttribute"))) {
                        AccentPolicy acc{ 4 /*ACCENT_ENABLE_ACRYLICBLURBEHIND*/, 2, 0x581D1F24u, 0 };
                        WinCompAttrData wca{ 19 /*WCA_ACCENT_POLICY*/, &acc, sizeof(acc) };
                        pWca(hwnd, &wca);
                    }
                }
            }
        }
        if (pExtend) {
            MARGINS m{ -1, -1, -1, -1 };
            pExtend(hwnd, &m);
        }
        FreeLibrary(dwm);
    }
}

void CreateRenderTarget() {
    ID3D11Texture2D* pBackBuffer = nullptr;
    HRESULT hr = E_FAIL;
    if (g_pSwapChain1)
        hr = g_pSwapChain1->GetBuffer(0, IID_PPV_ARGS(&pBackBuffer));
    else if (g_pSwapChain)
        hr = g_pSwapChain->GetBuffer(0, IID_PPV_ARGS(&pBackBuffer));
    if (SUCCEEDED(hr) && pBackBuffer) {
        g_pd3dDevice->CreateRenderTargetView(pBackBuffer, nullptr, &g_mainRenderTargetView);
        pBackBuffer->Release();
    }
}

void CleanupRenderTarget() {
    if (g_mainRenderTargetView) {
        g_mainRenderTargetView->Release();
        g_mainRenderTargetView = nullptr;
    }
}

bool TryCreateCompositionDeviceD3D(HWND hWnd) {
    static HMODULE s_dcomp = nullptr;
    if (!s_dcomp) s_dcomp = LoadLibraryW(L"dcomp.dll");
    if (!s_dcomp) return false;
    using FnDCompCreate = HRESULT(WINAPI*)(IDXGIDevice*, REFIID, void**);
    auto pDCompCreate = reinterpret_cast<FnDCompCreate>(GetProcAddress(s_dcomp, "DCompositionCreateDevice"));
    if (!pDCompCreate) return false;

    RECT rc{};
    GetClientRect(hWnd, &rc);
    UINT w = static_cast<UINT>(rc.right > rc.left ? rc.right - rc.left : 1180);
    UINT h = static_cast<UINT>(rc.bottom > rc.top ? rc.bottom - rc.top : 748);

    const D3D_FEATURE_LEVEL featureLevelArray[2] = { D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_10_0 };
    D3D_FEATURE_LEVEL featureLevel{};
    HRESULT hr = D3D11CreateDevice(
        nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, D3D11_CREATE_DEVICE_BGRA_SUPPORT,
        featureLevelArray, 2, D3D11_SDK_VERSION,
        &g_pd3dDevice, &featureLevel, &g_pd3dDeviceContext);
    if (FAILED(hr) || !g_pd3dDevice)
        return false;

    IDXGIDevice* dxgiDev = nullptr;
    IDXGIAdapter* dxgiAdp = nullptr;
    IDXGIFactory2* dxgiFac = nullptr;
    bool ok = false;
    if (SUCCEEDED(g_pd3dDevice->QueryInterface(IID_PPV_ARGS(&dxgiDev))) && dxgiDev &&
        SUCCEEDED(dxgiDev->GetAdapter(&dxgiAdp)) && dxgiAdp &&
        SUCCEEDED(dxgiAdp->GetParent(IID_PPV_ARGS(&dxgiFac))) && dxgiFac) {
        DXGI_SWAP_CHAIN_DESC1 sd{};
        sd.Width = w;
        sd.Height = h;
        sd.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
        sd.SampleDesc.Count = 1;
        sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
        sd.BufferCount = 2;
        sd.SwapEffect = DXGI_SWAP_EFFECT_FLIP_SEQUENTIAL;
        sd.AlphaMode = DXGI_ALPHA_MODE_PREMULTIPLIED;
        if (SUCCEEDED(dxgiFac->CreateSwapChainForComposition(g_pd3dDevice, &sd, nullptr, &g_pSwapChain1)) && g_pSwapChain1) {
            if (SUCCEEDED(pDCompCreate(dxgiDev, __uuidof(IDCompositionDevice), reinterpret_cast<void**>(&g_pDCompDevice))) &&
                g_pDCompDevice &&
                SUCCEEDED(g_pDCompDevice->CreateTargetForHwnd(hWnd, TRUE, &g_pDCompTarget)) &&
                SUCCEEDED(g_pDCompDevice->CreateVisual(&g_pDCompVisual)) &&
                SUCCEEDED(g_pDCompVisual->SetContent(g_pSwapChain1)) &&
                SUCCEEDED(g_pDCompTarget->SetRoot(g_pDCompVisual)) &&
                SUCCEEDED(g_pDCompDevice->Commit())) {
                ok = true;
            }
        }
    }
    if (dxgiFac) dxgiFac->Release();
    if (dxgiAdp) dxgiAdp->Release();
    if (dxgiDev) dxgiDev->Release();
    if (!ok) {
        if (g_pDCompVisual) { g_pDCompVisual->Release(); g_pDCompVisual = nullptr; }
        if (g_pDCompTarget) { g_pDCompTarget->Release(); g_pDCompTarget = nullptr; }
        if (g_pDCompDevice) { g_pDCompDevice->Release(); g_pDCompDevice = nullptr; }
        if (g_pSwapChain1) { g_pSwapChain1->Release(); g_pSwapChain1 = nullptr; }
        if (g_pd3dDeviceContext) { g_pd3dDeviceContext->Release(); g_pd3dDeviceContext = nullptr; }
        if (g_pd3dDevice) { g_pd3dDevice->Release(); g_pd3dDevice = nullptr; }
        return false;
    }
    CreateRenderTarget();
    g_glass_composited = true;
    theme::SetGlassComposited(true);
    return true;
}

bool CreateDeviceD3D(HWND hWnd) {
    if (TryCreateCompositionDeviceD3D(hWnd))
        return true;

    // Fallback when DirectComposition is unavailable (RDP / legacy adapter)
    const LONG_PTR ex = GetWindowLongPtrW(hWnd, GWL_EXSTYLE);
    if (ex & WS_EX_NOREDIRECTIONBITMAP) {
        SetWindowLongPtrW(hWnd, GWL_EXSTYLE, ex & ~static_cast<LONG_PTR>(WS_EX_NOREDIRECTIONBITMAP));
        SetWindowPos(hWnd, nullptr, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_FRAMECHANGED);
    }

    DXGI_SWAP_CHAIN_DESC sd{};
    sd.BufferCount = 2;
    sd.BufferDesc.Width = 0;
    sd.BufferDesc.Height = 0;
    sd.BufferDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    sd.BufferDesc.RefreshRate.Numerator = 60;
    sd.BufferDesc.RefreshRate.Denominator = 1;
    sd.Flags = DXGI_SWAP_CHAIN_FLAG_ALLOW_MODE_SWITCH;
    sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    sd.OutputWindow = hWnd;
    sd.SampleDesc.Count = 1;
    sd.SampleDesc.Quality = 0;
    sd.Windowed = TRUE;
    sd.SwapEffect = DXGI_SWAP_EFFECT_DISCARD;

    UINT createDeviceFlags = 0;
    D3D_FEATURE_LEVEL featureLevel{};
    const D3D_FEATURE_LEVEL featureLevelArray[2] = {D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_10_0};
    HRESULT res = D3D11CreateDeviceAndSwapChain(
        nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, createDeviceFlags,
        featureLevelArray, 2, D3D11_SDK_VERSION, &sd,
        &g_pSwapChain, &g_pd3dDevice, &featureLevel, &g_pd3dDeviceContext);
    if (FAILED(res)) {
        res = D3D11CreateDeviceAndSwapChain(
            nullptr, D3D_DRIVER_TYPE_WARP, nullptr, createDeviceFlags,
            featureLevelArray, 2, D3D11_SDK_VERSION, &sd,
            &g_pSwapChain, &g_pd3dDevice, &featureLevel, &g_pd3dDeviceContext);
    }
    if (res != S_OK) return false;
    g_glass_composited = false;
    theme::SetGlassComposited(false);
    CreateRenderTarget();
    return true;
}

void CleanupDeviceD3D() {
    CleanupRenderTarget();
    if (g_pDCompVisual) { g_pDCompVisual->Release(); g_pDCompVisual = nullptr; }
    if (g_pDCompTarget) { g_pDCompTarget->Release(); g_pDCompTarget = nullptr; }
    if (g_pDCompDevice) { g_pDCompDevice->Release(); g_pDCompDevice = nullptr; }
    if (g_pSwapChain1) { g_pSwapChain1->Release(); g_pSwapChain1 = nullptr; }
    if (g_pSwapChain) { g_pSwapChain->Release(); g_pSwapChain = nullptr; }
    if (g_pd3dDeviceContext) { g_pd3dDeviceContext->Release(); g_pd3dDeviceContext = nullptr; }
    if (g_pd3dDevice) { g_pd3dDevice->Release(); g_pd3dDevice = nullptr; }
}

LRESULT WINAPI WndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    if (ImGui_ImplWin32_WndProcHandler(hWnd, msg, wParam, lParam))
        return true;

    switch (msg) {
    case WM_SIZE:
        if (wParam == SIZE_MINIMIZED) return 0;
        g_ResizeWidth = LOWORD(lParam);
        g_ResizeHeight = HIWORD(lParam);
        return 0;
    case WM_GETMINMAXINFO: {
        auto* mmi = reinterpret_cast<MINMAXINFO*>(lParam);
        if (mmi) {
            mmi->ptMinTrackSize.x = 980;
            mmi->ptMinTrackSize.y = 640;
        }
        return 0;
    }
    case WM_SYSCOMMAND:
        if ((wParam & 0xfff0) == SC_KEYMENU) return 0;
        break;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hWnd, msg, wParam, lParam);
}

std::string Narrow(const std::wstring& w) {
    if (w.empty()) return {};
    int sz = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (sz <= 0) return {};
    std::string out(static_cast<size_t>(sz), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), out.data(), sz, nullptr, nullptr);
    return out;
}

struct AppState {
    int active_tab = 0; // 0: Dashboard, 1: Spoofer, 2: Cleaner, 3: Activity Log, 4: Leak Scanner
    bool elevated = false;
    std::atomic<bool> busy{false};
    std::mutex mtx;
    std::string status_banner = "Ready";
    bool last_ok = true;
    std::vector<aegis::spoofer::HwidCheckEntry> hwids;
    std::vector<aegis::spoofer::BanAuditEntry> audit_entries;
    std::vector<std::string> logs;
    std::vector<std::string> surface_report;

    // Automation / live diagnostics.
    bool auto_rescan = true;
    std::string last_scan_time;
    std::string last_report_text;
    int last_clean = 0, last_info = 0, last_leaks = 0, last_warn = 0;

    static std::wstring DebugLogPath() {
        wchar_t la[MAX_PATH]{};
        DWORD len = GetEnvironmentVariableW(L"LOCALAPPDATA", la, MAX_PATH);
        std::wstring dir = (len > 0 && len < MAX_PATH) ? std::wstring(la) : L".";
        dir += L"\\QizenSpoofer";
        CreateDirectoryW(dir.c_str(), nullptr);
        return dir + L"\\spoof_debug.log";
    }

    void AddLog(const std::string& line, bool reset_file = false) {
        SYSTEMTIME st{};
        GetLocalTime(&st);
        char ts[32]{};
        std::snprintf(ts, sizeof(ts), "[%02u:%02u:%02u.%03u] ",
                      st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);
        const std::string stamped = std::string(ts) + line;
        {
            std::lock_guard<std::mutex> lock(mtx);
            if (reset_file) logs.clear();
            if (logs.size() >= 4000) {
                logs.erase(logs.begin(), logs.begin() + 500);
            }
            logs.push_back(stamped);
        }
        HANDLE h = CreateFileW(
            DebugLogPath().c_str(),
            GENERIC_WRITE,
            FILE_SHARE_READ,
            nullptr,
            reset_file ? CREATE_ALWAYS : OPEN_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            if (!reset_file) SetFilePointer(h, 0, nullptr, FILE_END);
            std::string disk_line = stamped + "\r\n";
            DWORD written = 0;
            WriteFile(h, disk_line.data(), static_cast<DWORD>(disk_line.size()), &written, nullptr);
            FlushFileBuffers(h);
            CloseHandle(h);
        }
    }

    void LoadPreviousDebugLog() {
        std::ifstream in(DebugLogPath(), std::ios::in);
        if (!in.is_open()) return;
        std::vector<std::string> prev;
        std::string line;
        bool finished = false;
        while (std::getline(in, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (!line.empty()) {
                prev.push_back(line);
                if (line.find("Starting full spoof") != std::string::npos ||
                    line.find("[*] Starting full spoof...") != std::string::npos ||
                    line.find("Stopping EAC/Steam/EOS") != std::string::npos ||
                    line.find("EAC/Steam/EOS servisleri durduruluyor") != std::string::npos ||
                    line.find("Starting trace cleanup") != std::string::npos ||
                    line.find("[Trace] Starting trace cleanup...") != std::string::npos) {
                    finished = false;
                }
                if (line.find("Spoof completed") != std::string::npos ||
                    line.find("Spoof failed") != std::string::npos ||
                    line.find("Spoofer successful") != std::string::npos ||
                    line.find("Spoofer failure") != std::string::npos ||
                    line.find("Spoof completed") != std::string::npos ||
                    line.find("Spoof failed") != std::string::npos ||
                    line.find("Spoof succeeded") != std::string::npos ||
                    line.find("Spoof error") != std::string::npos ||
                    line.find("Deep Clean completed") != std::string::npos ||
                    line.find("Deep Clean failed") != std::string::npos ||
                    line.find("Deep Clean finished") != std::string::npos ||
                    line.find("Deep Clean failed") != std::string::npos ||
                    line.find("Trace cleanup completed") != std::string::npos ||
                    line.find("Trace cleanup failed") != std::string::npos ||
                    line.find("Trace cleanup finished") != std::string::npos ||
                    line.find("Trace cleanup failed") != std::string::npos) {
                    finished = true;
                }
            }
        }
        if (!prev.empty()) {
            std::lock_guard<std::mutex> lock(mtx);
            logs.push_back(("--- Previous session log (spoof_debug.log) ---"));
            for (const auto& l : prev) logs.push_back(l);
            if (!finished) {
                active_tab = 3; // Activity Log
                last_ok = false;
                status_banner = ("The previous session closed during a spoof - check the Activity Log");
            }
        }
    }
};

// ---------------------------------------------------------------------------
// Settings persistence: spoof options and automation toggles survive restarts.
// ---------------------------------------------------------------------------
std::wstring SettingsPath() {
    return AppDataDir() + L"\\settings.cfg";
}

void SaveSettings(const AppState& state, const aegis::spoofer::SpoofOptions& o) {
    HANDLE h = CreateFileW(SettingsPath().c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    auto b = [](bool v) { return v ? "1" : "0"; };
    std::string cfg;
    cfg += std::string("permanent_mode=") + b(o.permanent_mode) + "\n";
    cfg += std::string("spoof_disk=") + b(o.spoof_disk) + "\n";
    cfg += std::string("spoof_smbios=") + b(o.spoof_smbios) + "\n";
    cfg += std::string("spoof_volume=") + b(o.spoof_volume) + "\n";
    cfg += std::string("spoof_mac=") + b(o.spoof_mac) + "\n";
    cfg += std::string("spoof_gpu_edid=") + b(o.spoof_gpu_edid) + "\n";
    cfg += std::string("spoof_os_wmi=") + b(o.spoof_os_wmi) + "\n";
    cfg += std::string("spoof_pnp_parity=") + b(o.spoof_pnp_parity) + "\n";
    cfg += std::string("clean_game_traces=") + b(o.clean_game_traces) + "\n";
    cfg += std::string("clean_steam_auth=") + b(o.clean_steam_auth) + "\n";
    cfg += std::string("clean_forensics_net=") + b(o.clean_forensics_net) + "\n";
    cfg += std::string("touch_tpm=") + b(o.touch_tpm) + "\n";
    cfg += std::string("rotate_identity=") + b(o.rotate_identity) + "\n";
    cfg += std::string("auto_rescan=") + b(state.auto_rescan) + "\n";
    DWORD written = 0;
    WriteFile(h, cfg.data(), static_cast<DWORD>(cfg.size()), &written, nullptr);
    CloseHandle(h);
}

void LoadSettings(AppState& state, aegis::spoofer::SpoofOptions& o) {
    std::ifstream in(SettingsPath(), std::ios::in);
    if (!in.is_open()) return;
    std::string line;
    auto to_bool = [](const std::string& v) { return !v.empty() && v[0] == '1'; };
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        const size_t eq = line.find('=');
        if (eq == std::string::npos) continue;
        const std::string k = line.substr(0, eq);
        const bool v = to_bool(line.substr(eq + 1));
        if (k == "permanent_mode") o.permanent_mode = v;
        else if (k == "spoof_disk") o.spoof_disk = v;
        else if (k == "spoof_smbios") o.spoof_smbios = v;
        else if (k == "spoof_volume") o.spoof_volume = v;
        else if (k == "spoof_mac") o.spoof_mac = v;
        else if (k == "spoof_gpu_edid") o.spoof_gpu_edid = v;
        else if (k == "spoof_os_wmi") o.spoof_os_wmi = v;
        else if (k == "spoof_pnp_parity") o.spoof_pnp_parity = v;
        else if (k == "clean_game_traces") o.clean_game_traces = v;
        else if (k == "clean_steam_auth") o.clean_steam_auth = v;
        else if (k == "clean_forensics_net") o.clean_forensics_net = v;
        else if (k == "touch_tpm") o.touch_tpm = v;
        else if (k == "rotate_identity") o.rotate_identity = v;
        else if (k == "auto_rescan") state.auto_rescan = v;
    }
}

void ApplyTheme() {
    // Palette and style come from one place; refreshed each frame by theme::Apply().
    theme::ApplyStyle(theme::PaletteFor(theme::Target()));
}

void StartRefreshHwids(AppState& state) {
    if (state.busy.exchange(true)) return;
    {
        std::lock_guard<std::mutex> lock(state.mtx);
        state.status_banner = ("Scanning hardware identifiers...");
    }
    std::thread([&state]() {
        WorkerGuard guard;
        try {
            auto snap = aegis::spoofer::snapshot_current_hwids();
            std::vector<std::wstring> wlines;
            SurfacesAudit(wlines);
            std::vector<std::string> lines;
            lines.reserve(wlines.size());
            for (const auto& wl : wlines) {
                lines.push_back(Narrow(wl));
            }
            {
                std::lock_guard<std::mutex> lock(state.mtx);
                state.hwids = std::move(snap);
                state.surface_report = std::move(lines);
                state.status_banner = ("Hardware snapshot refreshed @ ") + LocalTimeStamp(false);
                state.last_ok = true;
            }
        } catch (...) {
            std::lock_guard<std::mutex> lock(state.mtx);
            state.last_ok = false;
            state.status_banner = ("Hardware snapshot failed: unexpected error");
        }
        state.busy = false;
    }).detach();
}

// One place that turns audit rows into counts + a copyable/exportable report.
// Honest statuses: OK (clean), INFO (live session data, not a leak),
// WARN and LEAK (counted as findings the user must act on).
void StoreAuditResult(AppState& state, std::vector<aegis::spoofer::BanAuditEntry>&& entries) {
    int leaks = 0, warns = 0, infos = 0, cleans = 0;
    for (const auto& e : entries) {
        if (e.status == "LEAK") ++leaks;
        else if (e.status == "WARN") ++warns;
        else if (e.status == "INFO") ++infos;
        else ++cleans;
    }

    const std::string ts = LocalTimeStamp(false);
    std::string report;
    report += "QizenSpoofer leak scan\r\n";
    report += "Timestamp: " + ts + "\r\n";
    report += "Summary: " + std::to_string(cleans) + " clean, " + std::to_string(infos) +
              " info, " + std::to_string(warns) + " warn, " + std::to_string(leaks) + " leak\r\n\r\n";
    for (const auto& e : entries) {
        report += "[" + e.status + "] " + e.category + " | " + e.probe + "\r\n";
        report += "    Value: " + e.value + "\r\n";
        report += "    Remediation: " + e.remediation + "\r\n\r\n";
    }

    const int findings = leaks + warns;
    {
        std::lock_guard<std::mutex> lock(state.mtx);
        state.audit_entries = std::move(entries);
        state.last_clean = cleans;
        state.last_info = infos;
        state.last_leaks = leaks;
        state.last_warn = warns;
        state.last_scan_time = ts;
        state.last_report_text = report;
        state.status_banner = findings == 0
            ? ("Leak Scan @ " + ts + ": all checks clean (" + std::to_string(cleans) +
               " clean, " + std::to_string(infos) + " live-session info, 0 leaks / mismatches)")
            : ("Leak Scan @ " + ts + ": " + std::to_string(findings) +
               " leak(s) / mismatch(es) found - fix before launching");
        state.last_ok = (findings == 0);
    }
}

void StartAuditScan(AppState& state) {
    if (state.busy.exchange(true)) return;
    {
        std::lock_guard<std::mutex> lock(state.mtx);
        state.status_banner = ("Scanning game / EAC traces and leak points...");
    }
    std::thread([&state]() {
        WorkerGuard guard;
        try {
            auto entries = aegis::spoofer::audit_ban_vectors();
            StoreAuditResult(state, std::move(entries));
        } catch (...) {
            std::lock_guard<std::mutex> lock(state.mtx);
            state.last_ok = false;
            state.status_banner = ("Leak Scan failed: unexpected error");
        }
        state.busy = false;
    }).detach();
}

bool ExportLeakReport(AppState& state, std::wstring* out_path = nullptr) {
    std::string body;
    {
        std::lock_guard<std::mutex> lock(state.mtx);
        body = state.last_report_text;
    }
    if (body.empty()) {
        // User pressed Export before any scan: snapshot the stored rows as-is.
        std::lock_guard<std::mutex> lock(state.mtx);
        body = "QizenSpoofer leak scan\r\nTimestamp: (no scan yet)\r\n";
        for (const auto& e : state.audit_entries) {
            body += "[" + e.status + "] " + e.category + " | " + e.value + "\r\n";
        }
    }
    const std::string compact = LocalTimeStamp(true);
    const std::wstring path = AppDataDir() + L"\\leak_report_" +
        std::wstring(compact.begin(), compact.end()) + L".txt";
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        DWORD written = 0;
        WriteFile(h, body.data(), static_cast<DWORD>(body.size()), &written, nullptr);
        CloseHandle(h);
        if (out_path) *out_path = path;
        return true;
    }
    return false;
}

void StartFullSpoof(AppState& state, const aegis::spoofer::SpoofOptions& opts) {
    if (state.busy.exchange(true)) return;
    state.AddLog(("[*] Starting full spoof..."), true);
    {
        std::lock_guard<std::mutex> lock(state.mtx);
        state.status_banner = ("Running full spoof...");
        state.last_ok = true;
    }
    std::thread([&state, opts]() {
        WorkerGuard guard;
        try {
            auto res = aegis::spoofer::run_full_spoof(opts, [&state](const std::string& msg) {
                state.AddLog(msg);
            });
            if (opts.spoof_gpu_edid || opts.clean_forensics_net) {
                state.AddLog("--- v2 enhancements ---");
                enhancements::run_all(
                    [&state](const std::string& m){ state.AddLog(m); },
                    opts.spoof_gpu_edid,
                    opts.clean_forensics_net,
                    opts.clean_forensics_net,
                    true,
                    true,
                    true,
                    false);
            }
            // Automatic post-spoof verification: rescan all surfaces and store
            // the same honest report the Leak Scanner tab produces.
            auto audit = aegis::spoofer::audit_ban_vectors();
            if (!res.checks.empty()) {
                std::lock_guard<std::mutex> lock(state.mtx);
                state.hwids = std::move(res.checks);
            }
            StoreAuditResult(state, std::move(audit));
            {
                std::lock_guard<std::mutex> lock(state.mtx);
                const bool verified_clean = (state.last_leaks == 0 && state.last_warn == 0);
                state.last_ok = res.ok && verified_clean;
                if (!res.ok) {
                    state.status_banner = res.summary.empty() ? "Spoof failed" : res.summary;
                } else if (!verified_clean) {
                    state.status_banner = "Spoof finished but leak scan still reports findings - check Leak Scanner";
                } else {
                    state.status_banner = res.summary.empty() ? "Spoof completed; post-spoof verification clean"
                                                              : res.summary + "; verification clean";
                }
            }
            if (!res.error_detail.empty()) {
                state.AddLog(("[!] Detail: ") + res.error_detail);
            }
        } catch (const std::exception& e) {
            {
                std::lock_guard<std::mutex> lock(state.mtx);
                state.last_ok = false;
                state.status_banner = ("Spoof failed with an exception");
            }
            state.AddLog(std::string(("[!] Exception: ")) + e.what());
        } catch (...) {
            {
                std::lock_guard<std::mutex> lock(state.mtx);
                state.last_ok = false;
                state.status_banner = ("Spoof failed with an unknown error");
            }
            state.AddLog(("[!] Unknown error during spoof"));
        }
        state.busy = false;
    }).detach();
}

void RotateProfileWinId(SPOOF_PROFILE& profile) {
    GUID g{};
    if (CoCreateGuid(&g) == S_OK) {
        wchar_t gbuf[64]{};
        swprintf_s(gbuf, L"%08lX-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X",
                   g.Data1, g.Data2, g.Data3,
                   g.Data4[0], g.Data4[1], g.Data4[2], g.Data4[3],
                   g.Data4[4], g.Data4[5], g.Data4[6], g.Data4[7]);
        wcsncpy_s(profile.MachineGuid, gbuf, _TRUNCATE);
    }
    uint32_t rnd[4]{};
    if (BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(rnd), sizeof(rnd), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        rnd[0] = static_cast<uint32_t>(GetTickCount64());
        rnd[1] = rnd[0] ^ 0x9E3779B9u;
        rnd[2] = rnd[1] ^ 0x85EBCA6Bu;
        rnd[3] = rnd[2] ^ 0xC2B2AE35u;
    }
    wchar_t pid[40]{};
    swprintf_s(pid, L"%05u-%05u-%05u-AA%03u",
               rnd[0] % 100000u, rnd[1] % 100000u, rnd[2] % 100000u, rnd[3] % 1000u);
    wcsncpy_s(profile.ProductId, pid, _TRUNCATE);
}

bool ApplyCleanerProfileOptions(AppState& state, bool clean_tpm, bool clean_winid, bool clean_wmi, bool evict_eac_tpm) {
    if (!clean_tpm && !clean_winid && !clean_wmi && !evict_eac_tpm)
        return true;

    bool all_ok = true;
    SPOOF_PROFILE profile{};
    bool have_profile = aegis::persist::load_profile(profile) && profile.IdentityValid;
    if (!have_profile) {
        MakeProfile(profile);
        have_profile = profile.IdentityValid != 0;
        if (have_profile && aegis::persist::save_profile(profile))
            state.AddLog(("[Identity] No stored profile; a new one was created and saved for the next full run."));
    } else if (clean_winid) {
        // Explicit MachineGuid rotation requested in Cleaner tab: rotate only
        // Windows Cryptography/ProductId while keeping SMBIOS/board fields intact.
        RotateProfileWinId(profile);
        aegis::persist::save_profile(profile);
    }

    if (clean_winid && have_profile) {
        std::wstring d;
        bool ok = WinIdApply(profile, d);
        aegis::spoofer::parity::spoof_os_and_telemetry_ids(profile.MachineGuid);
        if (!ok) all_ok = false;
        const std::string detail = d.empty()
            ? (("MachineGuid refreshed: ") + Narrow(profile.MachineGuid))
            : Narrow(d);
        state.AddLog(std::string(("[Windows Identity] ")) +
                     (ok ? ("OK: ") : ("Warning: ")) + detail);
    }
    if (clean_wmi && have_profile) {
        const std::string live_uuid = ReadLiveUuid();
        const std::string prof_uuid(profile.Uuid,
            strnlen(profile.Uuid, sizeof(profile.Uuid)));
        const bool table_matches =
            !live_uuid.empty() && _stricmp(live_uuid.c_str(), prof_uuid.c_str()) == 0;

        std::wstring d;
        bool ok = table_matches ? WmiIdentityApply(profile, d)
                                : WmiIdentityRestoreLive(d);
        if (!ok) all_ok = false;
        state.AddLog(std::string("[WMI] ") + (ok ? ("OK: ") : ("Warning: ")) + Narrow(d) +
            (table_matches ? (" (active profile mirror)")
                           : (" (physical table not patched - mirror kept on live values)")));
    }
    if (clean_tpm) {
        std::wstring d;
        std::wstring seed(profile.MachineGuid);
        bool ok = TpmIdentityApply(seed, d);
        state.AddLog(std::string("[TPM] ") + (ok ? ("OK: ") : ("Info: ")) + Narrow(d));
    }
    if (evict_eac_tpm) {
        std::wstring d;
        bool ok = TpmEvictEacKey(d);
        state.AddLog(std::string(("[TPM Quote Key] ")) +
                     (ok ? ("OK: ") : ("Info: ")) + Narrow(d));
    }
    return all_ok;
}

bool EnableShutdownPrivilege() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token))
        return false;
    LUID luid{};
    bool ok = false;
    if (LookupPrivilegeValueW(nullptr, SE_SHUTDOWN_NAME, &luid)) {
        TOKEN_PRIVILEGES tp{};
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        SetLastError(ERROR_SUCCESS);
        if (AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), nullptr, nullptr) &&
            GetLastError() == ERROR_SUCCESS)
            ok = true;
    }
    CloseHandle(token);
    return ok;
}

// Deep Clean schedules locked files (SRUM, Amcache rotation, profile DBs) for
// deletion at the next boot. Reboot automatically once the sweep has finished
// so the user cannot forget the mandatory restart; 8 seconds leaves the log
// visible and flushes every handle before Windows shuts down.
void RebootAfterDeepClean(AppState& state) {
    state.AddLog("[Deep Clean] Auto-reboot scheduled: restarting in 8 seconds...");
    {
        std::lock_guard<std::mutex> lock(state.mtx);
        state.status_banner = ("Deep Clean finished - rebooting in 8 seconds...");
        state.last_ok = true;
    }
    if (!EnableShutdownPrivilege()) {
        state.AddLog(("[!] SE_SHUTDOWN_NAME privilege could not be enabled (error " +
                      std::to_string(GetLastError()) + "); reboot manually.").c_str());
        return;
    }
    const DWORD reason = SHTDN_REASON_MAJOR_SOFTWARE | SHTDN_REASON_MINOR_UPGRADE |
                         SHTDN_REASON_FLAG_PLANNED;
    if (InitiateSystemShutdownExW(nullptr,
            const_cast<LPWSTR>(L"QizenSpoofer: Deep Clean finished. Rebooting to complete cleanup..."),
            8, TRUE, TRUE, reason))
        return;
    const DWORD init_err = GetLastError();
    if (ExitWindowsEx(EWX_REBOOT | EWX_FORCE, reason))
        return;
    state.AddLog(("[!] Automatic reboot failed (shutdown error " + std::to_string(init_err) +
                  ", reboot error " + std::to_string(GetLastError()) + "); reboot manually.").c_str());
}

void StartDeepClean(AppState& state, bool clean_tpm, bool clean_winid, bool clean_wmi, bool evict_eac_tpm, bool auto_reboot) {
    if (state.busy.exchange(true)) return;
    if (!state.elevated) {
        std::lock_guard<std::mutex> lock(state.mtx);
        state.status_banner = ("Deep Clean failed: run as administrator");
        state.last_ok = false;
        state.logs.push_back(("[-] Administrator rights are required for Deep Clean."));
        state.busy = false;
        return;
    }
    {
        std::lock_guard<std::mutex> lock(state.mtx);
        state.status_banner = ("Running Deep Clean...");
        state.last_ok = true;
    }
    state.AddLog("----------------------------------------");
    state.AddLog("[Deep Clean] Stopping EAC/Steam/EOS services and removing game traces...");
    std::thread([&state, clean_tpm, clean_winid, clean_wmi, evict_eac_tpm, auto_reboot]() {
        WorkerGuard guard;
        const HRESULT com_hr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
        bool all_ok = true;
        try {
            aegis::spoofer::parity::enable_all_cleaner_privileges();
            aegis::spoofer::parity::kill_anticheat_processes();
            aegis::spoofer::parity::stop_anticheat_services();

            TraceReport rep = CleanRobRunTraces(false);
            state.AddLog("[Deep Clean] Removed game/AC traces: " + std::to_string(rep.removed) +
                         " (AC-critical: " + std::to_string(rep.ac_removed) +
                         ", Failed: " + std::to_string(rep.failed) + ")");

            state.AddLog("[Deep Clean] Running deep system, Steam, EAC, Kefir and registry cleanup...");
            auto steam_roots = SteamRoots();
            aegis::spoofer::parity::DeepCleanReport deep_rep{};
            aegis::spoofer::parity::run_deep_cleaner_parity(steam_roots, &deep_rep);
            aegis::spoofer::parity::clean_steam_auth_traces(steam_roots, &deep_rep);
            state.AddLog("[Deep Clean] Result: Killed=" + std::to_string(deep_rep.processes_killed) +
                         ", ServicesStopped=" + std::to_string(deep_rep.services_stopped) +
                         ", Files=" + std::to_string(deep_rep.files_removed) +
                         ", Registry=" + std::to_string(deep_rep.reg_deleted) +
                         ", HiddenForensics=" + std::to_string(deep_rep.hidden_forensic_removed) +
                         ", ScheduledOnReboot=" + std::to_string(deep_rep.files_scheduled_reboot) +
                         ", Errors=" + std::to_string(deep_rep.files_failed + deep_rep.reg_failed));
            for (const auto& hl : deep_rep.hidden_labels) {
                state.AddLog("  [Hidden] " + hl);
            }
            for (const auto& w : deep_rep.warnings) {
                state.AddLog("  [!] " + w);
            }
            if (deep_rep.reg_failed > 0)
                all_ok = false;

            state.AddLog("[Deep Clean] Cleaning forensic traces, network caches and event logs...");
            auto er = enhancements::run_all(
                [&state](const std::string& m) { state.AddLog(m); },
                /*run_edid=*/false,
                /*run_forensics=*/true,
                /*run_network=*/true,
                /*run_ram=*/false,
                /*run_verify=*/false,
                /*run_diskreg=*/false,
                /*reset_nla_cache=*/true);
            state.AddLog("[Deep Clean] Summary: Prefetch=" + std::to_string(er.prefetch_wiped) +
                         ", BAM/DAM=" + std::to_string(er.bam_cleared) +
                         ", MUI=" + std::to_string(er.mui_cleared) +
                         ", ShimCache=" + std::string(er.shimcache_cleared ? "OK" : "Skipped") +
                         ", Amcache=" + std::string(er.amcache_rotated ? "Rotated" : "Skipped") +
                         ", HiddenForensics=" + std::to_string(er.hidden_forensic_removed));

            if (!ApplyCleanerProfileOptions(state, clean_tpm, clean_winid, clean_wmi, evict_eac_tpm))
                all_ok = false;

            if (deep_rep.files_scheduled_reboot > 0 || er.amcache_rotated) {
                state.AddLog("[Deep Clean] finished (reboot required so locked files / Amcache cleanup completes).");
            } else {
                state.AddLog("[Deep Clean] Deep Clean finished.");
            }
            {
                std::lock_guard<std::mutex> lock(state.mtx);
                if (!all_ok)
                    state.status_banner = ("Deep Clean finished with warnings (see Activity Log)");
                else if (deep_rep.files_scheduled_reboot > 0 || er.amcache_rotated)
                    state.status_banner = ("Deep Clean finished (reboot the machine before spoofing)");
                else
                    state.status_banner = ("Deep Clean finished");
                state.last_ok = all_ok;
            }
            if (auto_reboot)
                RebootAfterDeepClean(state);
        } catch (const std::exception& e) {
            state.AddLog(std::string(("[!] Deep Clean failed with an exception: ")) + e.what());
            std::lock_guard<std::mutex> lock(state.mtx);
            state.status_banner = ("Deep Clean failed with an exception");
            state.last_ok = false;
        } catch (...) {
            state.AddLog(("[!] Deep Clean failed with an unknown error."));
            std::lock_guard<std::mutex> lock(state.mtx);
            state.status_banner = ("Deep Clean failed with an unknown error");
            state.last_ok = false;
        }
        if (SUCCEEDED(com_hr)) CoUninitialize();
        state.busy = false;
    }).detach();
}

void StartTraceClean(AppState& state, bool clean_tpm, bool clean_winid, bool clean_wmi, bool evict_eac_tpm) {
    if (state.busy.exchange(true)) return;
    {
        std::lock_guard<std::mutex> lock(state.mtx);
        state.status_banner = ("Cleaning traces and caches...");
        state.last_ok = true;
    }
    state.AddLog("----------------------------------------");
    state.AddLog("[Trace] Starting trace cleanup...");
    std::thread([&state, clean_tpm, clean_winid, clean_wmi, evict_eac_tpm]() {
        WorkerGuard guard;
        const HRESULT com_hr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
        bool all_ok = true;
        try {
            if (state.elevated) {
                aegis::spoofer::parity::enable_all_cleaner_privileges();
                aegis::spoofer::parity::kill_anticheat_processes();
                aegis::spoofer::parity::stop_anticheat_services();
            }

            TraceReport rep = CleanRobRunTraces(false);
            state.AddLog("[Trace] Removed: " + std::to_string(rep.removed) +
                         " (AC-critical: " + std::to_string(rep.ac_removed) +
                         ", system leftovers: " + std::to_string(rep.sys_removed) + ")" +
                         ", Missing: " + std::to_string(rep.missing) +
                         ", Failed: " + std::to_string(rep.failed));
            if (rep.ac_removed == 0) {
                state.AddLog("[Trace] AC-critical areas clean. Repeated matches = Windows temp/prefetch (harmless).");
            } else {
                for (const auto &lbl : rep.ac_labels) {
                    state.AddLog("  [AC] " + Narrow(lbl));
                }
            }
            for (const auto& l : rep.lines) {
                state.AddLog("  " + Narrow(l));
            }

            if (!state.elevated && (clean_tpm || clean_winid || clean_wmi || evict_eac_tpm)) {
                state.AddLog("[!] Not running elevated: HKLM identity/TPM/Prefetch steps skipped.");
                all_ok = false;
            } else {
                if (!ApplyCleanerProfileOptions(state, clean_tpm, clean_winid, clean_wmi, evict_eac_tpm))
                    all_ok = false;
            }
            state.AddLog(all_ok ? "[Trace] Trace cleanup finished."
                                : "[Trace] Trace cleanup finished (partial).");
            {
                std::lock_guard<std::mutex> lock(state.mtx);
                state.status_banner = all_ok
                    ? ("Trace cleanup finished")
                    : ("Trace cleanup partial (run as administrator for a full clean)");
                state.last_ok = all_ok;
            }
        } catch (const std::exception& e) {
            state.AddLog(std::string(("[!] Trace cleanup failed with an exception: ")) + e.what());
            std::lock_guard<std::mutex> lock(state.mtx);
            state.status_banner = ("Trace cleanup failed with an exception");
            state.last_ok = false;
        } catch (...) {
            state.AddLog(("[!] Trace cleanup failed with an unknown error."));
            std::lock_guard<std::mutex> lock(state.mtx);
            state.status_banner = ("Trace cleanup failed with an unknown error");
            state.last_ok = false;
        }
        if (SUCCEEDED(com_hr)) CoUninitialize();
        state.busy = false;
    }).detach();
}

} // namespace

LONG WINAPI CrashLogFilter(EXCEPTION_POINTERS* ep) {
    if (ep && ep->ExceptionRecord) {
        wchar_t path[MAX_PATH]{};
        GetEnvironmentVariableW(L"ProgramData", path, MAX_PATH);
        std::wstring dir = std::wstring(path[0] ? path : L"C:\\ProgramData") + L"\\SysIntegrityBackup";
        CreateDirectoryW(dir.c_str(), nullptr);
        std::ofstream os(dir + L"\\crash.log", std::ios::app);
        if (os) {
            HMODULE mod = nullptr;
            GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                reinterpret_cast<LPCWSTR>(ep->ExceptionRecord->ExceptionAddress), &mod);
            uintptr_t base = reinterpret_cast<uintptr_t>(mod);
            uintptr_t addr = reinterpret_cast<uintptr_t>(ep->ExceptionRecord->ExceptionAddress);
            char msg[256]{};
            std::snprintf(msg, sizeof(msg),
                "[!] UNHANDLED EXCEPTION 0x%08lX at 0x%llX (offset 0x%llX)\r\n",
                static_cast<unsigned long>(ep->ExceptionRecord->ExceptionCode),
                static_cast<unsigned long long>(addr),
                static_cast<unsigned long long>(mod ? (addr - base) : 0ULL));
            os << msg;

            HANDLE hd = CreateFileW(AppState::DebugLogPath().c_str(), GENERIC_WRITE, FILE_SHARE_READ,
                nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (hd != INVALID_HANDLE_VALUE) {
                SetFilePointer(hd, 0, nullptr, FILE_END);
                DWORD w = 0;
                WriteFile(hd, msg, static_cast<DWORD>(std::strlen(msg)), &w, nullptr);
                FlushFileBuffers(hd);
                CloseHandle(hd);
            }
        }
    }
    return EXCEPTION_EXECUTE_HANDLER;
}

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, PWSTR lpCmdLine, int) {
    SetUnhandledExceptionFilter(CrashLogFilter);
    i18n::Load();
    theme::Load();
    if (lpCmdLine && wcsstr(lpCmdLine, L"--boot-apply") != nullptr) {
        if (aegis::spoofer::has_incomplete_spoof_recovery()) {
            aegis::spoofer::restore_all_backups();
            return 0;
        }
        aegis::spoofer::apply_boot_persistence_profile();
        forensics::clear_eventlogs();
        return 0;
    }

    auto make_rand_w = [](size_t len) -> std::wstring {
        static constexpr wchar_t kAlnum[] = L"abcdefghijklmnopqrstuvwxyz0123456789";
        std::vector<uint8_t> b(len);
        BCryptGenRandom(nullptr, b.data(), static_cast<ULONG>(b.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        std::wstring out(len, L'a');
        for (size_t i = 0; i < len; ++i)
            out[i] = kAlnum[b[i] % (sizeof(kAlnum) / sizeof(wchar_t) - 1)];
        return out;
    };

    const bool is_child_run = (lpCmdLine && wcsstr(lpCmdLine, L"--child-run") != nullptr);
    if (!is_child_run) {
        wchar_t self_path[MAX_PATH]{};
        wchar_t temp_dir[MAX_PATH]{};
        if (GetModuleFileNameW(nullptr, self_path, MAX_PATH) && GetTempPathW(MAX_PATH, temp_dir)) {
            std::wstring rand_exe = std::wstring(temp_dir) + make_rand_w(12) + L".exe";
            if (CopyFileW(self_path, rand_exe.c_str(), FALSE)) {
                std::wstring cmd = L"\"" + rand_exe + L"\" --child-run --orig-exe \"" + self_path + L"\"";
                STARTUPINFOW si{};
                si.cb = sizeof(si);
                PROCESS_INFORMATION pi{};
                if (CreateProcessW(rand_exe.c_str(), cmd.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
                    CloseHandle(pi.hThread);
                    CloseHandle(pi.hProcess);
                    return 0;
                }
                DeleteFileW(rand_exe.c_str());
            }
        }
    } else if (lpCmdLine) {
        const wchar_t* tag = wcsstr(lpCmdLine, L"--orig-exe \"");
        if (tag) {
            tag += 12;
            const wchar_t* endq = wcschr(tag, L'"');
            if (endq && endq > tag)
                aegis::persist::persist_exe_override().assign(tag, static_cast<size_t>(endq - tag));
        }
    }

    const int killed_on_launch = aegis::spoofer::parity::kill_anticheat_processes();

    const std::wstring wnd_cls = make_rand_w(12);
    const std::wstring wnd_title = make_rand_w(10);

    WNDCLASSEXW wc{
        sizeof(wc), CS_CLASSDC, WndProc, 0L, 0L, hInstance, nullptr,
        LoadCursorW(nullptr, IDC_ARROW), nullptr, nullptr, wnd_cls.c_str(), nullptr
    };
    RegisterClassExW(&wc);

    HWND hwnd = CreateWindowExW(
        WS_EX_NOREDIRECTIONBITMAP,
        wc.lpszClassName, wnd_title.c_str(),
        WS_OVERLAPPEDWINDOW, 120, 100, 1180, 748,
        nullptr, nullptr, wc.hInstance, nullptr);

    ApplyWindowGlassBackdrop(hwnd);

    if (!CreateDeviceD3D(hwnd)) {
        CleanupDeviceD3D();
        UnregisterClassW(wc.lpszClassName, wc.hInstance);
        return 1;
    }

    ShowWindow(hwnd, SW_SHOWDEFAULT);
    UpdateWindow(hwnd);

    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGuiIO& io = ImGui::GetIO();
    io.IniFilename = nullptr;
    io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard;
    {
        static const ImWchar kTrRanges[] = {
            0x0020, 0x00FF,
            0x0100, 0x017F,
            0x2010, 0x2026,
            0,
        };
        wchar_t win_dir[MAX_PATH]{};
        GetWindowsDirectoryW(win_dir, MAX_PATH);
        std::wstring font_w = std::wstring(win_dir[0] ? win_dir : L"C:\\Windows") + L"\\Fonts\\segoeui.ttf";
        if (GetFileAttributesW(font_w.c_str()) == INVALID_FILE_ATTRIBUTES)
            font_w = std::wstring(win_dir[0] ? win_dir : L"C:\\Windows") + L"\\Fonts\\tahoma.ttf";
        std::string font_a = Narrow(font_w);
        if (!font_a.empty() && GetFileAttributesW(font_w.c_str()) != INVALID_FILE_ATTRIBUTES)
            io.Fonts->AddFontFromFileTTF(font_a.c_str(), 17.0f, nullptr, kTrRanges);
    }
    ApplyTheme();

    ImGui_ImplWin32_Init(hwnd);
    ImGui_ImplDX11_Init(g_pd3dDevice, g_pd3dDeviceContext);

    AppState state;
    state.LoadPreviousDebugLog();
    if (killed_on_launch > 0) {
        state.AddLog(std::string(("[+] Launch terminator: closed ")) +
                     std::to_string(killed_on_launch) +
                     (" Steam / EAC / game process(es)."));
    }
    state.elevated = aegis::spoofer::is_elevated();
    if (state.elevated && aegis::spoofer::has_incomplete_spoof_recovery()) {
        bool recovered = aegis::spoofer::restore_all_backups();
        state.status_banner = recovered
            ? ("Recovered from incomplete spoof shutdown (backup restored)")
            : ("Detected incomplete spoof; backup recovery attempted");
        state.logs.push_back(recovered
            ? ("[Recovery] Incomplete spoof detected from a previous crash/reboot - pre-spoof backup restored.")
            : ("[Recovery] Incomplete spoof detected - partial backup restore completed."));
    }
    StartRefreshHwids(state);
    StoreAuditResult(state, aegis::spoofer::audit_ban_vectors());

    bool opt_clean_tpm = false;
    bool opt_clean_winid = true;
    bool opt_clean_wmi = true;
    bool opt_clean_journal = false;
    bool opt_auto_reboot = false;
    aegis::spoofer::SpoofOptions spoof_opts;
    LoadSettings(state, spoof_opts);
    double last_auto_scan = 0.0;

    bool done = false;
    while (!done) {
        MSG msg;
        while (PeekMessageW(&msg, nullptr, 0U, 0U, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
            if (msg.message == WM_QUIT) done = true;
        }
        if (done) break;

        if (!g_pd3dDevice) {
            if (CreateDeviceD3D(hwnd)) {
                ImGui_ImplDX11_Init(g_pd3dDevice, g_pd3dDeviceContext);
            } else {
                Sleep(250);
                continue;
            }
        }

        if (g_ResizeWidth != 0 && g_ResizeHeight != 0) {
            CleanupRenderTarget();
            if (g_pSwapChain1) {
                g_pSwapChain1->ResizeBuffers(0, g_ResizeWidth, g_ResizeHeight, DXGI_FORMAT_UNKNOWN, 0);
                if (g_pDCompDevice) g_pDCompDevice->Commit();
            } else if (g_pSwapChain) {
                g_pSwapChain->ResizeBuffers(0, g_ResizeWidth, g_ResizeHeight, DXGI_FORMAT_UNKNOWN, 0);
            }
            g_ResizeWidth = g_ResizeHeight = 0;
            CreateRenderTarget();
        }

        {
            static LARGE_INTEGER freq{};
            static LARGE_INTEGER prev{};
            if (freq.QuadPart == 0) QueryPerformanceFrequency(&freq);
            LARGE_INTEGER now{};
            QueryPerformanceCounter(&now);
            float dt = 1.0f / 60.0f;
            if (prev.QuadPart != 0 && freq.QuadPart != 0) {
                dt = static_cast<float>(static_cast<double>(now.QuadPart - prev.QuadPart) /
                                        static_cast<double>(freq.QuadPart));
            }
            prev = now;
            theme::BeginFrame(state.active_tab, dt);
        }

        ImGui_ImplDX11_NewFrame();
        ImGui_ImplWin32_NewFrame();
        ImGui::NewFrame();

        // Automation: while the Leak Scanner tab is visible, refresh the scan
        // every 8 seconds unless another worker (spoof/clean) is busy.
        if (state.auto_rescan && state.active_tab == 4) {
            const double now = ImGui::GetTime();
            if (!state.busy.load() && now - last_auto_scan >= 8.0) {
                last_auto_scan = now;
                StartAuditScan(state);
            }
        }

        // Palette is applied before the window is drawn - no edge jump during transitions.
        theme::Apply();
        const theme::Palette& pal = theme::P();

        const ImGuiViewport* vp = ImGui::GetMainViewport();
        ImGui::SetNextWindowPos(vp->Pos);
        ImGui::SetNextWindowSize(vp->Size);
        ImGui::Begin("QizenSpooferRoot", nullptr,
                     ImGuiWindowFlags_NoDecoration | ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoBringToFrontOnFocus);

        {
            ImDrawList* bg = ImGui::GetWindowDrawList();
            const ImVec2 wp = ImGui::GetWindowPos();
            const ImVec2 ws = ImGui::GetWindowSize();
            theme::Glow(bg, ImVec2(wp.x + ws.x * 0.84f, wp.y + ws.y * 0.08f),
                        ws.x * 0.48f, theme::WithAlpha(pal.accent, 0.14f), 7);
            theme::Glow(bg, ImVec2(wp.x + ws.x * 0.14f, wp.y + ws.y * 0.94f),
                        ws.x * 0.44f, theme::WithAlpha(pal.accent_hi, 0.09f), 6);
            theme::Scanline(bg, ImVec2(wp.x, wp.y), ImVec2(wp.x + ws.x, wp.y + ws.y),
                            theme::WithAlpha(pal.accent, 0.035f));
        }

        // ================================================================
        // Top bar
        // ================================================================
        ImGui::BeginChild("TopBar", ImVec2(0, 66), true);
        {
            ImDrawList* dl = ImGui::GetWindowDrawList();
            const ImVec2 c0 = ImGui::GetWindowPos();
            const ImVec2 cs = ImGui::GetWindowSize();
            theme::GlassChrome(dl, c0, ImVec2(c0.x + cs.x, c0.y + cs.y), 16.0f, pal, 1.15f);

            const ImVec2 lp(c0.x + 16.0f, c0.y + 17.0f);
            const ImVec2 lq(lp.x + 32.0f, lp.y + 32.0f);
            dl->AddRectFilled(lp, lq, ImColor(pal.accent_lo.x, pal.accent_lo.y, pal.accent_lo.z, 1.0f), 9.0f);
            const ImVec4 ring = theme::Pulse(2.0f, 0.45f, 0.95f);
            dl->AddRect(lp, lq, ImColor(ring.x, ring.y, ring.z, ring.w), 9.0f, 0, 1.7f);
            dl->AddText(ImVec2(lp.x + 10.0f, lp.y + 7.0f),
                        ImColor(pal.accent_hi.x, pal.accent_hi.y, pal.accent_hi.z, 1.0f), "Q");

            dl->AddText(ImVec2(lp.x + 44.0f, c0.y + 19.0f),
                        ImColor(pal.accent.x, pal.accent.y, pal.accent.z, 1.0f), "QIZENSPOOFER");
            dl->AddText(ImVec2(lp.x + 44.0f, c0.y + 38.0f),
                        ImColor(pal.text_dim.x, pal.text_dim.y, pal.text_dim.z, 1.0f),
                        ("hardware identity suite"));

            const char* admin_txt = state.elevated ? ("ADMIN: ELEVATED")
                                                   : ("ADMIN: REQUIRED");
            const ImVec4 admin_col = state.elevated ? pal.ok : pal.bad;
            const float admin_w = ImGui::CalcTextSize(admin_txt).x;
            const float right = c0.x + cs.x - 16.0f;
            const float admin_x = right - admin_w;
            const float pal_x = admin_x - 12.0f - 34.0f;

            {
                const ImVec2 dot(admin_x - 12.0f, c0.y + 33.0f);
                const float ph = 0.5f + 0.5f * std::sin(theme::Time() * 3.2f);
                dl->AddCircleFilled(dot, 9.0f + ph * 4.0f,
                                    ImColor(admin_col.x, admin_col.y, admin_col.z, 0.10f + ph * 0.10f), 24);
                dl->AddCircleFilled(dot, 4.0f, ImColor(admin_col.x, admin_col.y, admin_col.z, 0.95f), 16);
                dl->AddText(ImVec2(admin_x, c0.y + 25.0f),
                            ImColor(admin_col.x, admin_col.y, admin_col.z, 1.0f), admin_txt);
            }

            ImGui::SetCursorScreenPos(ImVec2(pal_x, c0.y + 20.0f));
            ImGui::PushStyleColor(ImGuiCol_Button, pal.frame_hover);
            ImGui::PushStyleColor(ImGuiCol_ButtonHovered, pal.accent_lo);
            ImGui::PushStyleColor(ImGuiCol_ButtonActive, pal.accent);
            if (ImGui::Button("##palette", ImVec2(34.0f, 26.0f))) ImGui::OpenPopup("##PaletteMenu");
            ImGui::PopStyleColor(3);
            {
                const ImVec2 b0 = ImGui::GetItemRectMin();
                const ImVec2 b1 = ImGui::GetItemRectMax();
                dl->AddRectFilled(ImVec2(b0.x + 7.0f, b0.y + 7.0f), ImVec2(b1.x - 7.0f, b1.y - 7.0f),
                                  ImColor(pal.accent.x, pal.accent.y, pal.accent.z, 1.0f), 4.0f);
            }
            if (ImGui::BeginPopup("##PaletteMenu")) {
                ImGui::TextDisabled("%s", ("THEME"));
                ImGui::Separator();
                for (int i = 0; i < static_cast<int>(theme::PaletteId::Count); ++i) {
                    const theme::PaletteId id = static_cast<theme::PaletteId>(i);
                    const theme::Palette pv = theme::PaletteFor(id);
                    ImGui::PushStyleColor(ImGuiCol_Text, pv.accent);
                    if (ImGui::Selectable(theme::PaletteName(id), theme::Target() == id)) {
                        theme::SetPalette(id);
                        theme::Save();
                    }
                    ImGui::PopStyleColor();
                }
                ImGui::EndPopup();
            }
        }
        ImGui::EndChild();

        // ================================================================
        // Sidebar
        // ================================================================
        ImGui::BeginChild("Sidebar", ImVec2((std::max)(theme::SidebarWidth(), 120.0f), 0), true);
        {
            ImDrawList* dl = ImGui::GetWindowDrawList();
            const ImVec2 s0 = ImGui::GetWindowPos();
            const ImVec2 ss = ImGui::GetWindowSize();
            theme::GlassChrome(dl, s0, ImVec2(s0.x + ss.x, s0.y + ss.y), 16.0f, pal, 1.0f);
            theme::AccentRail(dl, ImVec2(s0.x + 1.0f, s0.y + 14.0f),
                              ImVec2(s0.x + 3.5f, s0.y + ss.y - 14.0f), pal.accent);

            auto NavItem = [&](const char* label, int tab) {
                const bool active = (state.active_tab == tab);
                const ImVec2 p = ImGui::GetCursorScreenPos();
                const float w = ImGui::GetContentRegionAvail().x;
                ImDrawList* nd = ImGui::GetWindowDrawList();

                // Smooth hover: each item keeps its own approach value.
                static float hover[8]{};
                const bool hot = ImGui::IsMouseHoveringRect(p, ImVec2(p.x + w, p.y + 38.0f));
                const int idx = (tab >= 0 && tab < 8) ? tab : 7;
                hover[idx] = theme::Approach(hover[idx], hot ? 1.0f : 0.0f, 13.0f, theme::Dt());

                const float lift = active ? 1.0f : hover[idx];
                const ImVec4 plate = theme::Lerp(theme::WithAlpha(pal.panel, 0.25f),
                                                 theme::WithAlpha(pal.accent, 0.24f),
                                                 active ? 0.65f : 0.35f * hover[idx]);
                nd->AddRectFilled(p, ImVec2(p.x + w, p.y + 38.0f), ImColor(plate.x, plate.y, plate.z, plate.w), 10.0f);
                if (active || hover[idx] > 0.05f) {
                    nd->AddRect(p, ImVec2(p.x + w, p.y + 38.0f),
                                ImColor(pal.border_hi.x, pal.border_hi.y, pal.border_hi.z,
                                        active ? 0.26f : 0.14f * hover[idx]), 10.0f, 0, 1.0f);
                }
                // Accent bar grows from the left on the selected/hovered item.
                if (lift > 0.01f) {
                    const float bh = 38.0f * theme::EaseOutCubic(lift);
                    nd->AddRectFilled(ImVec2(p.x + 1.0f, p.y + (38.0f - bh) * 0.5f),
                                      ImVec2(p.x + 3.5f, p.y + (38.0f + bh) * 0.5f),
                                      ImColor(pal.accent.x, pal.accent.y, pal.accent.z, 0.55f + 0.45f * lift), 2.0f);
                }
                if (active) {
                    theme::NavUnderline(nd, ImVec2(p.x + 8.0f, p.y + 34.0f),
                                        ImVec2(p.x + w - 8.0f, p.y + 37.0f),
                                        pal.accent, theme::TabFade());
                }

                ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0, 0, 0, 0));
                ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(0, 0, 0, 0));
                ImGui::PushStyleColor(ImGuiCol_ButtonActive, ImVec4(0, 0, 0, 0));
                ImGui::PushStyleColor(ImGuiCol_Text, theme::Lerp(pal.text_dim, pal.text, lift));
                if (ImGui::Button(label, ImVec2(w, 38.0f))) state.active_tab = tab;
                ImGui::PopStyleColor(4);
                ImGui::Spacing();
            };

            NavItem(("  Dashboard"), 0);
            NavItem(("  Spoofer"), 1);
            NavItem(("  Cleaner"), 2);
            NavItem(("  Leak Scanner"), 4);
            NavItem(("  Activity Log"), 3);
        }
        ImGui::EndChild();

        // ================================================================
        // Content
        // ================================================================
        ImGui::SameLine(0, 12.0f);
        ImGui::BeginChild("Content", ImVec2(0, 0), false);

        // Status bar
        ImGui::BeginChild("StatusBar", ImVec2(0, 42), true);
        {
            ImDrawList* dl = ImGui::GetWindowDrawList();
            const ImVec2 c0 = ImGui::GetWindowPos();
            const ImVec2 cs = ImGui::GetWindowSize();
            theme::GlassChrome(dl, c0, ImVec2(c0.x + cs.x, c0.y + cs.y), 16.0f, pal, 0.9f);
            const ImVec4 dot = state.busy.load() ? pal.info : (state.last_ok ? pal.ok : pal.bad);
            const float ph = 0.5f + 0.5f * std::sin(theme::Time() * 3.0f);
            dl->AddCircleFilled(ImVec2(c0.x + 18.0f, c0.y + 21.0f), 8.0f + ph * 4.0f,
                                ImColor(dot.x, dot.y, dot.z, 0.12f + ph * 0.10f), 24);
            dl->AddCircleFilled(ImVec2(c0.x + 18.0f, c0.y + 21.0f), 4.0f,
                                ImColor(dot.x, dot.y, dot.z, 0.95f), 16);
            ImGui::SetCursorPosX(34.0f);
            ImGui::SetCursorPosY(12.0f);
            {
                std::lock_guard<std::mutex> lock(state.mtx);
                const ImVec4 sc = state.busy.load() ? pal.info : (state.last_ok ? pal.ok : pal.bad);
                ImGui::TextColored(sc, "Status: %s", state.status_banner.c_str());
            }
        }
        ImGui::EndChild();

        // Tab transition: slide up + fade
        ImGui::SetCursorPosY(ImGui::GetCursorPosY() + theme::ContentOffset());
        ImGui::PushStyleVar(ImGuiStyleVar_Alpha,
                            ImGui::GetStyle().Alpha * (0.30f + 0.70f * theme::TabFade()));
        ImGui::BeginChild("MainBody", ImVec2(0, 0), true);
        {
            const ImVec2 m0 = ImGui::GetWindowPos();
            const ImVec2 ms = ImGui::GetWindowSize();
            theme::GlassChrome(ImGui::GetWindowDrawList(), m0, ImVec2(m0.x + ms.x, m0.y + ms.y), 16.0f, pal, 1.0f);
        }
        const bool is_busy = state.busy.load();

        if (state.active_tab == 0) {
            if (is_busy) ImGui::BeginDisabled();
            if (ImGui::Button(("Refresh Hardware Snapshot"), ImVec2(230, 34))) {
                StartRefreshHwids(state);
                StartAuditScan(state);
            }
            if (is_busy) ImGui::EndDisabled();

            ImGui::Spacing();
            std::lock_guard<std::mutex> lock(state.mtx);
            if (ImGui::BeginTable("HwidTable", 4,
                                  ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY,
                                  ImVec2(0, ImGui::GetContentRegionAvail().y * 0.65f))) {
                ImGui::TableSetupColumn(("Identifier"), ImGuiTableColumnFlags_WidthFixed, 195.0f);
                ImGui::TableSetupColumn(("Before / Current"), ImGuiTableColumnFlags_WidthStretch);
                ImGui::TableSetupColumn(("After"), ImGuiTableColumnFlags_WidthStretch);
                ImGui::TableSetupColumn(("Status"), ImGuiTableColumnFlags_WidthFixed, 100.0f);
                ImGui::TableHeadersRow();

                for (const auto& row : state.hwids) {
                    ImGui::TableNextRow();
                    const bool scanned_only = row.after.empty();
                    const ImVec4 rc = scanned_only ? pal.text : (row.changed ? pal.ok : pal.warn);
                    ImGui::PushStyleColor(ImGuiCol_Text, rc);
                    ImGui::TableSetColumnIndex(0); ImGui::TextUnformatted(row.name.c_str());
                    ImGui::TableSetColumnIndex(1); ImGui::TextUnformatted(row.before.c_str());
                    ImGui::TableSetColumnIndex(2); ImGui::TextUnformatted(row.after.empty() ? "-" : row.after.c_str());
                    ImGui::PopStyleColor();
                    ImGui::TableSetColumnIndex(3);
                    if (row.after.empty()) {
                        StatusPill("SCANNED", pal.info);
                    } else if (row.changed) {
                        StatusPill("SPOOFED", pal.ok);
                    } else {
                        StatusPill("UNCHANGED", pal.warn);
                    }
                }
                ImGui::EndTable();
            }

            ImGui::Spacing();
            ImGui::TextColored(pal.accent, "%s",
                               ("Surface Integrity Check"));
            ImGui::BeginChild("SurfaceBox", ImVec2(0, 0), true);
            {
                const ImVec2 b0 = ImGui::GetWindowPos();
                const ImVec2 bs = ImGui::GetWindowSize();
                theme::GlassChrome(ImGui::GetWindowDrawList(), b0, ImVec2(b0.x + bs.x, b0.y + bs.y), 14.0f, pal, 0.8f);
            }
            for (const auto& s : state.surface_report) {
                const ImVec4 lc = LogLineColor(s, pal);
                ImGui::PushStyleColor(ImGuiCol_Text, lc);
                ImGui::TextWrapped("%s", s.c_str());
                ImGui::PopStyleColor();
            }
            ImGui::EndChild();
        } else if (state.active_tab == 1) {
            ImGui::TextWrapped("%s", ("Runs the granular kernel + usermode spoof & cleaner pipeline: disk filter, synced SMBIOS/registry, "
                "volume serials, MAC + Wi-Fi Direct address, multi-GPU VideoID/VBIOS/EDID, OS/32-bit telemetry parity, PnP/HardwareConfig, "
                "ROB RUN + EAC/EOS trace wipe, full Steam session/userdata clean, and forensic/network cache flush. TPM stays protected by default."));
            ImGui::Spacing();
            ImGui::Checkbox(("Permanent Mode (Auto-Apply Boot SSD & SMBIOS on Startup)"), &spoof_opts.permanent_mode);
            ImGui::SameLine(0, 20);
            ImGui::Checkbox(("Rotate identity (new HWID)"),
                            &spoof_opts.rotate_identity);
            if (ImGui::IsItemHovered())
                ImGui::SetTooltip("%s", ("Off: keeps the stored hardware identity, so the machine presents\n"
                    "the same fingerprint on every boot. On: generates a brand new\n"
                    "identity for this run (the only way to change the profile)."));
            ImGui::SameLine(0, 20);
            if (ImGui::Button(("Select All Safe"))) {
                spoof_opts.spoof_disk = true;
                spoof_opts.spoof_smbios = true;
                spoof_opts.spoof_volume = true;
                spoof_opts.spoof_mac = true;
                spoof_opts.spoof_gpu_edid = true;
                spoof_opts.spoof_os_wmi = true;
                spoof_opts.spoof_pnp_parity = true;
                spoof_opts.clean_game_traces = true;
                spoof_opts.clean_steam_auth = true;
                spoof_opts.clean_forensics_net = true;
                spoof_opts.touch_tpm = false;
            }
            ImGui::SameLine();
            if (ImGui::Button(("Reset Defaults"))) {
                spoof_opts = aegis::spoofer::SpoofOptions{};
            }
            ImGui::Spacing();

            ImGui::BeginChild("SpoofOptsCard", ImVec2(0, 200), true);
            {
                const ImVec2 o0 = ImGui::GetWindowPos();
                const ImVec2 os = ImGui::GetWindowSize();
                theme::GlassChrome(ImGui::GetWindowDrawList(), o0, ImVec2(o0.x + os.x, o0.y + os.y), 14.0f, pal, 0.9f);
            }
            if (ImGui::BeginTable("SpoofOptsTable", 2, ImGuiTableFlags_SizingStretchSame)) {
                ImGui::TableNextRow();
                ImGui::TableSetColumnIndex(0);
                ImGui::Checkbox(("Spoof Disk Serial Numbers (WDM Filter)"), &spoof_opts.spoof_disk);
                ImGui::Checkbox(("Sync SMBIOS + BIOS Registry"), &spoof_opts.spoof_smbios);
                ImGui::Checkbox(("Spoof Volume Serial Numbers"), &spoof_opts.spoof_volume);
                ImGui::Checkbox(("Randomize Physical + Wi-Fi Direct MACs"), &spoof_opts.spoof_mac);
                ImGui::Checkbox(("Spoof GPU VideoID / VBIOS / EDID"), &spoof_opts.spoof_gpu_edid);
                ImGui::Checkbox(("Spoof OS / WMI / WOW6432 / SQM / AdID"), &spoof_opts.spoof_os_wmi);

                ImGui::TableSetColumnIndex(1);
                ImGui::Checkbox(("Clean HardwareConfig / PnP / MountedDevices"), &spoof_opts.spoof_pnp_parity);
                ImGui::Checkbox(("Clean ROB RUN / EAC / EOS / Kefir / Sentry"), &spoof_opts.clean_game_traces);
                ImGui::Checkbox(("Clean Steam Account Traces (userdata / ssfn / tokens)"), &spoof_opts.clean_steam_auth);
                ImGui::Checkbox(("Clean Forensic / Network / ARP / USN / Event Logs"), &spoof_opts.clean_forensics_net);
                ImGui::PushStyleColor(ImGuiCol_Text, pal.warn);
                ImGui::Checkbox(("Touch TPM WMI & EAC Key (OFF = Safe)"), &spoof_opts.touch_tpm);
                ImGui::PopStyleColor();
                ImGui::EndTable();
            }
            ImGui::EndChild();

            ImGui::Spacing();
            if (is_busy) ImGui::BeginDisabled();
            if (ImGui::Button(("Start Full Spoof"), ImVec2(210, 40))) {
                SaveSettings(state, spoof_opts);
                StartFullSpoof(state, spoof_opts);
            }
            ImGui::SameLine();
            if (ImGui::Button(("Disable Boot Persistence"), ImVec2(230, 40))) {
                bool ok = aegis::spoofer::disable_boot_persistence();
                std::lock_guard<std::mutex> lock(state.mtx);
                state.status_banner = ok ? ("Boot persistence disabled")
                                         : ("No active boot persistence task found");
                state.last_ok = true;
                state.logs.push_back(ok ? ("[+] Boot persistence task removed; the stored identity is kept for future runs.")
                                        : ("[*] There was no active boot persistence task."));
            }
            ImGui::SameLine();
            if (ImGui::Button(("Restore Backup (Undo)"), ImVec2(235, 40))) {
                bool ok = aegis::spoofer::restore_all_backups();
                std::lock_guard<std::mutex> lock(state.mtx);
                state.status_banner = ok ? ("Pre-spoof backup restored")
                                         : ("Restore attempted (no full backup file found)");
                state.last_ok = ok;
                state.logs.push_back(ok ? ("[+] All backed-up registry keys, MAC, GPU, EDID and persistence settings were reverted.")
                                        : ("[!] Journaled values were reverted; the binary backup file was not found."));
            }
            if (is_busy) ImGui::EndDisabled();
            ImGui::Spacing();
            ImGui::Separator();
            ImGui::Spacing();

            std::lock_guard<std::mutex> lock(state.mtx);
            ImGui::BeginChild("SpoofLogs", ImVec2(0, 0), true);
            {
                const ImVec2 l0 = ImGui::GetWindowPos();
                const ImVec2 ls = ImGui::GetWindowSize();
                theme::GlassChrome(ImGui::GetWindowDrawList(), l0, ImVec2(l0.x + ls.x, l0.y + ls.y), 14.0f, pal, 0.8f);
            }
            for (const auto& line : state.logs) {
                const ImVec4 lc = LogLineColor(line, pal);
                ImGui::PushStyleColor(ImGuiCol_Text, lc);
                ImGui::TextWrapped("%s", line.c_str());
                ImGui::PopStyleColor();
            }
            if (ImGui::GetScrollY() >= ImGui::GetScrollMaxY() - 20.0f)
                ImGui::SetScrollHereY(1.0f);
            ImGui::EndChild();
        } else if (state.active_tab == 2) {
            ImGui::TextWrapped("%s", ("Run game trace, Steam account/session cleanup, cache and Windows telemetry cleanup on its own, without mapping the full driver."));
            ImGui::Spacing();
            ImGui::BeginChild("CleanOptsCard", ImVec2(0, 174), true);
            {
                const ImVec2 o0 = ImGui::GetWindowPos();
                const ImVec2 os = ImGui::GetWindowSize();
                theme::GlassChrome(ImGui::GetWindowDrawList(), o0, ImVec2(o0.x + os.x, o0.y + os.y), 14.0f, pal, 0.9f);
            }
            ImGui::Checkbox(("Clean TPM Endorsement Registry"), &opt_clean_tpm);
            ImGui::Checkbox(("Refresh Windows Cryptography / MachineGuid"), &opt_clean_winid);
            ImGui::Checkbox(("Refresh WMI Hardware Identity"), &opt_clean_wmi);
            ImGui::Checkbox(("Remove Persistent EAC TPM Quote Key"), &opt_clean_journal);
            ImGui::Checkbox(("Auto-Reboot After Deep Clean"), &opt_auto_reboot);
            ImGui::EndChild();
            ImGui::Spacing();
            if (is_busy) ImGui::BeginDisabled();
            if (ImGui::Button(("Clean Selected Traces"), ImVec2(220, 38))) {
                SaveSettings(state, spoof_opts);
                StartTraceClean(state, opt_clean_tpm, opt_clean_winid, opt_clean_wmi, opt_clean_journal);
            }
            ImGui::SameLine();
            if (ImGui::Button(("Start Deep Clean"), ImVec2(240, 38))) {
                SaveSettings(state, spoof_opts);
                StartDeepClean(state, opt_clean_tpm, opt_clean_winid, opt_clean_wmi, opt_clean_journal, opt_auto_reboot);
            }
            if (is_busy) ImGui::EndDisabled();
            ImGui::Spacing();
            ImGui::Separator();
            ImGui::Spacing();

            std::lock_guard<std::mutex> lock(state.mtx);
            ImGui::BeginChild("CleanerLogs", ImVec2(0, 0), true);
            {
                const ImVec2 l0 = ImGui::GetWindowPos();
                const ImVec2 ls = ImGui::GetWindowSize();
                theme::GlassChrome(ImGui::GetWindowDrawList(), l0, ImVec2(l0.x + ls.x, l0.y + ls.y), 14.0f, pal, 0.8f);
            }
            for (const auto& line : state.logs) {
                const ImVec4 lc = LogLineColor(line, pal);
                ImGui::PushStyleColor(ImGuiCol_Text, lc);
                ImGui::TextWrapped("%s", line.c_str());
                ImGui::PopStyleColor();
            }
            if (ImGui::GetScrollY() >= ImGui::GetScrollMaxY() - 20.0f)
                ImGui::SetScrollHereY(1.0f);
            ImGui::EndChild();
        } else if (state.active_tab == 4) {
            ImGui::TextWrapped("%s", ("Audits every live surface the game (WindowsHardwareApi / UnityPlayer / DevToDev / Sentry), EOSSDK and "
                "EasyAntiCheat_EOS read to detect banned devices: CPUID vs registry, SMBIOS vs BIOS, disk multi-IOCTL & "
                "USBSTOR, TPM WMI security, MAC / Bluetooth PAN, 32-bit telemetry parity, leftover traces and old kernel devices."));
            ImGui::Spacing();
            if (is_busy) ImGui::BeginDisabled();
            if (ImGui::Button(("Scan Ban Vectors & Traces"), ImVec2(260, 36))) {
                StartAuditScan(state);
            }
            if (is_busy) ImGui::EndDisabled();
            ImGui::SameLine();
            if (ImGui::Checkbox(("Auto-rescan every 8 s"), &state.auto_rescan)) {
                SaveSettings(state, spoof_opts);
            }
            ImGui::SameLine();
            if (ImGui::Button(("Export Report..."), ImVec2(150, 36))) {
                std::wstring report_path;
                if (ExportLeakReport(state, &report_path)) {
                    state.AddLog("[Report] Saved: " + Narrow(report_path));
                    ShellExecuteW(nullptr, L"open", report_path.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
                } else {
                    state.AddLog("[!] Could not write the leak report file.");
                }
            }
            ImGui::Spacing();

            {
                std::lock_guard<std::mutex> lock(state.mtx);
                const float avail_w = ImGui::GetContentRegionAvail().x;
                const float gap = 10.0f;
                const float card_w = (std::max)(110.0f, (avail_w - gap * 3.0f) / 4.0f);
                const float card_h = 62.0f;
                ImDrawList* dl = ImGui::GetWindowDrawList();
                auto card = [&](const char* label, int count, const ImVec4& col, bool is_last) {
                    const ImVec2 p = ImGui::GetCursorScreenPos();
                    const ImVec2 q(p.x + card_w, p.y + card_h);
                    theme::GlassCard(dl, p, q, 12.0f, pal, col, 0.08f);
                    dl->AddCircleFilled(ImVec2(p.x + 14.0f, p.y + 18.0f), 4.0f,
                                        ImColor(col.x, col.y, col.z, 0.95f), 14);
                    char num_buf[24]{};
                    std::snprintf(num_buf, sizeof(num_buf), "%d", count);
                    dl->AddText(ImVec2(p.x + 26.0f, p.y + 10.0f),
                                ImColor(col.x, col.y, col.z, 1.0f), num_buf);
                    dl->AddText(ImVec2(p.x + 14.0f, p.y + 34.0f),
                                ImColor(pal.text_dim.x, pal.text_dim.y, pal.text_dim.z, pal.text_dim.w), label);
                    ImGui::Dummy(ImVec2(card_w, card_h));
                    if (!is_last) ImGui::SameLine(0.0f, gap);
                };
                card("CLEAN", state.last_clean, pal.ok, false);
                card("INFO (live session)", state.last_info, pal.info, false);
                card("WARN", state.last_warn, pal.warn, false);
                card("LEAK", state.last_leaks, pal.bad, true);
                if (!state.last_scan_time.empty()) {
                    ImGui::TextDisabled("Last scan: %s", state.last_scan_time.c_str());
                } else {
                    ImGui::TextDisabled("No scan yet.");
                }
            }
            ImGui::Separator();
            ImGui::Spacing();

            std::lock_guard<std::mutex> lock(state.mtx);
            if (ImGui::BeginTable("LeakTable", 5,
                                  ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable,
                                  ImVec2(0, 0))) {
                ImGui::TableSetupColumn(("Category"), ImGuiTableColumnFlags_WidthFixed, 150.0f);
                ImGui::TableSetupColumn(("Game / EAC Checkpoint"), ImGuiTableColumnFlags_WidthFixed, 230.0f);
                ImGui::TableSetupColumn(("Detected Live Value"), ImGuiTableColumnFlags_WidthStretch);
                ImGui::TableSetupColumn(("Status"), ImGuiTableColumnFlags_WidthFixed, 82.0f);
                ImGui::TableSetupColumn(("Remediation"), ImGuiTableColumnFlags_WidthStretch);
                ImGui::TableHeadersRow();

                for (const auto& row : state.audit_entries) {
                    ImGui::TableNextRow();
                    const bool row_good = (row.status == "OK");
                    const ImVec4 rc = row_good             ? pal.ok
                                    : (row.status == "INFO") ? pal.info
                                    : (row.status == "WARN") ? pal.warn
                                    :                          pal.bad;
                    ImGui::PushStyleColor(ImGuiCol_Text, rc);
                    ImGui::TableSetColumnIndex(0); ImGui::TextUnformatted(row.category.c_str());
                    ImGui::TableSetColumnIndex(1); ImGui::TextWrapped("%s", row.probe.c_str());
                    ImGui::TableSetColumnIndex(2); ImGui::TextWrapped("%s", row.value.c_str());
                    ImGui::PopStyleColor();
                    ImGui::TableSetColumnIndex(3);
                    if (row_good) {
                        StatusPill("CLEAN", pal.ok);
                    } else if (row.status == "WARN") {
                        StatusPill("WARN", pal.warn);
                    } else if (row.status == "INFO") {
                        StatusPill("INFO", pal.info);
                    } else {
                        StatusPill("LEAK", pal.bad);
                    }
                    ImGui::TableSetColumnIndex(4);
                    ImGui::PushStyleColor(ImGuiCol_Text, rc);
                    ImGui::TextWrapped("%s", row.remediation.c_str());
                    ImGui::PopStyleColor();
                }
                ImGui::EndTable();
            }
        } else if (state.active_tab == 3) {
            static bool errors_only = false;
            static bool auto_scroll = true;
            if (ImGui::Button(("Copy Logs"))) {
                std::lock_guard<std::mutex> lock(state.mtx);
                std::string all;
                for (const auto& l : state.logs) { all += l; all += "\n"; }
                ImGui::SetClipboardText(all.c_str());
            }
            ImGui::SameLine();
            if (ImGui::Button(("Clear Logs"))) {
                std::lock_guard<std::mutex> lock(state.mtx);
                state.logs.clear();
            }
            ImGui::SameLine();
            if (ImGui::Button(("Open Log File"))) {
                ShellExecuteW(nullptr, L"open", AppState::DebugLogPath().c_str(), nullptr, nullptr, SW_SHOWNORMAL);
            }
            ImGui::SameLine();
            ImGui::Checkbox(("Errors / Warnings Only"), &errors_only);
            ImGui::SameLine();
            ImGui::Checkbox(("Auto-scroll"), &auto_scroll);
            ImGui::Spacing();
            std::lock_guard<std::mutex> lock(state.mtx);
            ImGui::BeginChild("AllLogs", ImVec2(0, 0), true);
            {
                const ImVec2 l0 = ImGui::GetWindowPos();
                const ImVec2 ls = ImGui::GetWindowSize();
                theme::GlassChrome(ImGui::GetWindowDrawList(), l0, ImVec2(l0.x + ls.x, l0.y + ls.y), 14.0f, pal, 0.8f);
            }
            for (const auto& line : state.logs) {
                const bool is_err = LineLooksBad(line);
                if (errors_only && !is_err) continue;
                const ImVec4 col = LogLineColor(line, pal);
                ImGui::PushStyleColor(ImGuiCol_Text, col);
                ImGui::TextWrapped("%s", line.c_str());
                ImGui::PopStyleColor();
            }
            if (auto_scroll && ImGui::GetScrollY() >= ImGui::GetScrollMaxY() - 20.0f) {
                ImGui::SetScrollHereY(1.0f);
            }
            ImGui::EndChild();
        }

        ImGui::EndChild();   // MainBody
        ImGui::PopStyleVar();
        ImGui::EndChild();   // Content
        ImGui::End();

        ImGui::Render();
        const float clear_color[4] = {
            g_glass_composited ? 0.0f : pal.bg.x,
            g_glass_composited ? 0.0f : pal.bg.y,
            g_glass_composited ? 0.0f : pal.bg.z,
            g_glass_composited ? 0.0f : 1.00f
        };
        g_pd3dDeviceContext->OMSetRenderTargets(1, &g_mainRenderTargetView, nullptr);
        g_pd3dDeviceContext->ClearRenderTargetView(g_mainRenderTargetView, clear_color);
        ImGui_ImplDX11_RenderDrawData(ImGui::GetDrawData());
        HRESULT hr = g_pSwapChain1
            ? g_pSwapChain1->Present(1, 0)
            : (g_pSwapChain ? g_pSwapChain->Present(1, 0) : DXGI_ERROR_DEVICE_REMOVED);
        if (hr == DXGI_ERROR_DEVICE_REMOVED || hr == DXGI_ERROR_DEVICE_RESET) {
            ImGui_ImplDX11_Shutdown();
            CleanupDeviceD3D();
            bool recreated = false;
            for (int attempt = 0; attempt < 24 && !recreated; ++attempt) {
                Sleep(250);
                if (CreateDeviceD3D(hwnd)) {
                    ImGui_ImplDX11_Init(g_pd3dDevice, g_pd3dDeviceContext);
                    recreated = true;
                }
            }
            if (!recreated) {
                Sleep(100);
            }
        }
    }

    // Wait for detached workers (scan/spoof/clean) so AppState outlives them.
    for (int i = 0; i < 600 && g_workers.load() > 0; ++i) Sleep(50);

    ImGui_ImplDX11_Shutdown();
    ImGui_ImplWin32_Shutdown();
    ImGui::DestroyContext();
    CleanupDeviceD3D();
    DestroyWindow(hwnd);
    UnregisterClassW(wc.lpszClassName, wc.hInstance);
    if (is_child_run) {
        wchar_t self_path[MAX_PATH]{};
        if (GetModuleFileNameW(nullptr, self_path, MAX_PATH)) {
            MoveFileExW(self_path, nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
            std::wstring cmd = L"cmd.exe /C ping 127.0.0.1 -n 2 > nul & del /f /q \"" + std::wstring(self_path) + L"\"";
            STARTUPINFOW si{};
            si.cb = sizeof(si);
            si.dwFlags = STARTF_USESHOWWINDOW;
            si.wShowWindow = SW_HIDE;
            PROCESS_INFORMATION pi{};
            if (CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
        }
    }
    return 0;
}
