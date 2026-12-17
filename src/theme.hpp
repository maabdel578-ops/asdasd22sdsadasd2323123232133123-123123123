// theme.hpp — palette + animation engine for the QizenSpoofer shell.
//
// Everything visual lives here: named palettes, a smooth crossfade between
// them, per-frame easing helpers, and a small animated accent pulse. The
// spoofer pipeline never touches this file.
#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <Windows.h>

#include <algorithm>
#include <cmath>
#include <string>

#include "imgui.h"

namespace theme {

// ---------------------------------------------------------------------------
// Easing
// ---------------------------------------------------------------------------
inline float Saturate(float v) { return v < 0.0f ? 0.0f : (v > 1.0f ? 1.0f : v); }
inline float EaseOutCubic(float t) { t = Saturate(t); const float u = 1.0f - t; return 1.0f - u * u * u; }
inline float EaseInOutCubic(float t) {
    t = Saturate(t);
    return t < 0.5f ? 4.0f * t * t * t : 1.0f - std::pow(-2.0f * t + 2.0f, 3.0f) * 0.5f;
}
inline float EaseOutBack(float t) {
    t = Saturate(t);
    constexpr float c1 = 1.70158f;
    constexpr float c3 = c1 + 1.0f;
    const float u = t - 1.0f;
    return 1.0f + c3 * u * u * u + c1 * u * u;
}

// Frame-rate independent approach. `speed` ~ 1/s: higher is snappier.
inline float Approach(float current, float target, float speed, float dt) {
    const float k = 1.0f - std::exp(-speed * (dt > 0.0f ? dt : 0.0f));
    return current + (target - current) * k;
}

inline ImVec4 Lerp(const ImVec4& a, const ImVec4& b, float t) {
    return ImVec4(a.x + (b.x - a.x) * t,
                  a.y + (b.y - a.y) * t,
                  a.z + (b.z - a.z) * t,
                  a.w + (b.w - a.w) * t);
}

inline ImVec4 WithAlpha(ImVec4 c, float a) { c.w = a; return c; }
inline ImVec4 Scale(ImVec4 c, float f) { return ImVec4(c.x * f, c.y * f, c.z * f, c.w); }
inline ImVec4 Mix(const ImVec4& a, const ImVec4& b, float t) { return Lerp(a, b, Saturate(t)); }

// ---------------------------------------------------------------------------
// Palette
// ---------------------------------------------------------------------------
enum class PaletteId { SmokedGlass = 0, Midnight, NeonRed, Emerald, Crimson, Amber, Frost, Violet, Count };

inline const char* PaletteName(PaletteId p) {
    switch (p) {
    case PaletteId::SmokedGlass: return "SMOKED GLASS";
    case PaletteId::Midnight:    return "MIDNIGHT";
    case PaletteId::NeonRed:     return "NEON RED";
    case PaletteId::Emerald:     return "EMERALD";
    case PaletteId::Crimson:     return "CRIMSON";
    case PaletteId::Amber:       return "AMBER";
    case PaletteId::Frost:       return "FROST";
    case PaletteId::Violet:      return "VIOLET";
    default:                     return "?";
    }
}

struct Palette {
    ImVec4 bg;        // window background
    ImVec4 panel;     // child / card background
    ImVec4 raised;    // slightly lifted surface
    ImVec4 border;
    ImVec4 border_hi; // crisp glass top specular rim
    ImVec4 text;
    ImVec4 text_dim;
    ImVec4 frame;
    ImVec4 frame_hover;
    ImVec4 frame_active;
    ImVec4 accent;
    ImVec4 accent_hi;
    ImVec4 accent_lo;
    ImVec4 header;
    ImVec4 header_hover;
    ImVec4 row;
    ImVec4 row_alt;
    ImVec4 ok;
    ImVec4 warn;
    ImVec4 bad;
    ImVec4 info;
};

inline Palette MakePalette(ImVec4 bg, ImVec4 panel, ImVec4 border, ImVec4 text,
                           ImVec4 frame, ImVec4 accent, ImVec4 ok, ImVec4 warn, ImVec4 bad,
                           ImVec4 info = ImVec4(0.420f, 0.780f, 0.990f, 1.00f),
                           ImVec4 border_hi = ImVec4(1.000f, 1.000f, 1.000f, 0.160f)) {
    Palette p{};
    p.bg = bg;
    p.panel = panel;
    p.raised = Lerp(panel, ImVec4(1, 1, 1, (std::min)(1.0f, panel.w + 0.16f)), 0.07f);
    p.border = border;
    p.border_hi = border_hi;
    p.text = text;
    p.text_dim = Lerp(text, WithAlpha(bg, text.w), 0.40f);
    p.text_dim.w = (std::max)(0.82f, text.w * 0.90f);
    p.frame = frame;
    p.frame_hover = Lerp(frame, ImVec4(1, 1, 1, (std::min)(1.0f, frame.w + 0.12f)), 0.10f);
    p.frame_active = Lerp(frame, WithAlpha(accent, (std::min)(1.0f, frame.w + 0.18f)), 0.22f);
    p.accent = accent;
    p.accent_hi = Lerp(accent, ImVec4(1, 1, 1, accent.w), 0.28f);
    p.accent_lo = Lerp(accent, WithAlpha(bg, 0.85f), 0.46f);
    p.header = Lerp(panel, WithAlpha(accent, (std::min)(1.0f, panel.w + 0.14f)), 0.12f);
    p.header_hover = Lerp(panel, WithAlpha(accent, (std::min)(1.0f, panel.w + 0.20f)), 0.24f);
    p.row = WithAlpha(panel, 0.0f);
    p.row_alt = Lerp(panel, ImVec4(1, 1, 1, panel.w), 0.045f);
    p.ok = ok;
    p.warn = warn;
    p.bad = bad;
    p.info = info;
    return p;
}

inline Palette PaletteFor(PaletteId id) {
    switch (id) {
    case PaletteId::SmokedGlass:
        // Neutral smoked grey frosted glass: translucent slate panels over native
        // acrylic blur, luminous cool-grey rims, high-contrast pearl text.
        return MakePalette(ImVec4(0.110f, 0.118f, 0.132f, 0.48f),
                           ImVec4(0.172f, 0.184f, 0.206f, 0.50f),
                           ImVec4(0.780f, 0.820f, 0.880f, 0.20f),
                           ImVec4(0.950f, 0.962f, 0.985f, 1.00f),
                           ImVec4(0.225f, 0.240f, 0.268f, 0.54f),
                           ImVec4(0.600f, 0.760f, 0.960f, 1.00f),
                           ImVec4(0.250f, 0.910f, 0.560f, 1.00f),
                           ImVec4(0.980f, 0.740f, 0.260f, 1.00f),
                           ImVec4(0.980f, 0.340f, 0.390f, 1.00f),
                           ImVec4(0.450f, 0.790f, 1.000f, 1.00f),
                           ImVec4(1.000f, 1.000f, 1.000f, 0.18f));
    case PaletteId::NeonRed:
        // Frosted smoked crimson shell: deep translucent ruby glass, ember borders,
        // honest emerald/blue/amber/crimson semantic indicators.
        return MakePalette(ImVec4(0.068f, 0.024f, 0.032f, 0.62f),
                           ImVec4(0.118f, 0.040f, 0.052f, 0.58f),
                           ImVec4(0.820f, 0.240f, 0.320f, 0.34f),
                           ImVec4(0.990f, 0.860f, 0.880f, 1.00f),
                           ImVec4(0.195f, 0.060f, 0.078f, 0.62f),
                           ImVec4(1.000f, 0.200f, 0.340f, 1.00f),
                           ImVec4(0.240f, 0.940f, 0.560f, 1.00f),
                           ImVec4(0.980f, 0.740f, 0.260f, 1.00f),
                           ImVec4(1.000f, 0.260f, 0.320f, 1.00f),
                           ImVec4(0.450f, 0.790f, 1.000f, 1.00f),
                           ImVec4(1.000f, 0.820f, 0.850f, 0.16f));
    case PaletteId::Emerald:
        return MakePalette(ImVec4(0.042f, 0.078f, 0.064f, 0.60f),
                           ImVec4(0.075f, 0.132f, 0.106f, 0.58f),
                           ImVec4(0.320f, 0.680f, 0.520f, 0.28f),
                           ImVec4(0.910f, 0.970f, 0.940f, 1.00f),
                           ImVec4(0.115f, 0.190f, 0.155f, 0.62f),
                           ImVec4(0.200f, 0.860f, 0.550f, 1.00f),
                           ImVec4(0.300f, 0.920f, 0.580f, 1.00f),
                           ImVec4(0.980f, 0.760f, 0.280f, 1.00f),
                           ImVec4(0.980f, 0.350f, 0.380f, 1.00f),
                           ImVec4(0.450f, 0.800f, 1.000f, 1.00f),
                           ImVec4(0.860f, 1.000f, 0.930f, 0.16f));
    case PaletteId::Crimson:
        return MakePalette(ImVec4(0.076f, 0.042f, 0.052f, 0.62f),
                           ImVec4(0.128f, 0.074f, 0.088f, 0.58f),
                           ImVec4(0.640f, 0.360f, 0.420f, 0.30f),
                           ImVec4(0.980f, 0.935f, 0.945f, 1.00f),
                           ImVec4(0.185f, 0.105f, 0.124f, 0.62f),
                           ImVec4(0.940f, 0.320f, 0.400f, 1.00f),
                           ImVec4(0.320f, 0.900f, 0.580f, 1.00f),
                           ImVec4(0.980f, 0.760f, 0.300f, 1.00f),
                           ImVec4(0.980f, 0.320f, 0.340f, 1.00f),
                           ImVec4(0.450f, 0.790f, 1.000f, 1.00f),
                           ImVec4(1.000f, 0.880f, 0.900f, 0.15f));
    case PaletteId::Amber:
        return MakePalette(ImVec4(0.078f, 0.064f, 0.040f, 0.62f),
                           ImVec4(0.132f, 0.108f, 0.068f, 0.58f),
                           ImVec4(0.700f, 0.540f, 0.280f, 0.28f),
                           ImVec4(0.995f, 0.960f, 0.900f, 1.00f),
                           ImVec4(0.188f, 0.152f, 0.095f, 0.62f),
                           ImVec4(0.980f, 0.680f, 0.220f, 1.00f),
                           ImVec4(0.340f, 0.900f, 0.560f, 1.00f),
                           ImVec4(0.990f, 0.820f, 0.330f, 1.00f),
                           ImVec4(0.980f, 0.360f, 0.340f, 1.00f),
                           ImVec4(0.450f, 0.800f, 1.000f, 1.00f),
                           ImVec4(1.000f, 0.950f, 0.820f, 0.15f));
    case PaletteId::Frost:
        return MakePalette(ImVec4(0.840f, 0.880f, 0.930f, 0.66f),
                           ImVec4(0.910f, 0.940f, 0.975f, 0.62f),
                           ImVec4(0.550f, 0.640f, 0.760f, 0.42f),
                           ImVec4(0.100f, 0.140f, 0.200f, 1.00f),
                           ImVec4(0.820f, 0.870f, 0.925f, 0.70f),
                           ImVec4(0.130f, 0.470f, 0.830f, 1.00f),
                           ImVec4(0.100f, 0.580f, 0.350f, 1.00f),
                           ImVec4(0.760f, 0.500f, 0.060f, 1.00f),
                           ImVec4(0.820f, 0.180f, 0.220f, 1.00f),
                           ImVec4(0.120f, 0.460f, 0.850f, 1.00f),
                           ImVec4(1.000f, 1.000f, 1.000f, 0.55f));
    case PaletteId::Violet:
        return MakePalette(ImVec4(0.062f, 0.052f, 0.098f, 0.62f),
                           ImVec4(0.108f, 0.092f, 0.162f, 0.58f),
                           ImVec4(0.460f, 0.380f, 0.760f, 0.30f),
                           ImVec4(0.950f, 0.940f, 0.995f, 1.00f),
                           ImVec4(0.158f, 0.132f, 0.236f, 0.62f),
                           ImVec4(0.640f, 0.450f, 0.980f, 1.00f),
                           ImVec4(0.320f, 0.900f, 0.600f, 1.00f),
                           ImVec4(0.960f, 0.760f, 0.280f, 1.00f),
                           ImVec4(0.970f, 0.340f, 0.400f, 1.00f),
                           ImVec4(0.450f, 0.800f, 1.000f, 1.00f),
                           ImVec4(0.920f, 0.880f, 1.000f, 0.16f));
    case PaletteId::Midnight:
    default:
        return MakePalette(ImVec4(0.062f, 0.075f, 0.110f, 0.58f),
                           ImVec4(0.102f, 0.122f, 0.175f, 0.55f),
                           ImVec4(0.420f, 0.500f, 0.680f, 0.26f),
                           ImVec4(0.935f, 0.955f, 0.992f, 1.00f),
                           ImVec4(0.145f, 0.175f, 0.248f, 0.60f),
                           ImVec4(0.280f, 0.840f, 0.820f, 1.00f),
                           ImVec4(0.280f, 0.900f, 0.580f, 1.00f),
                           ImVec4(0.960f, 0.760f, 0.260f, 1.00f),
                           ImVec4(0.960f, 0.350f, 0.380f, 1.00f),
                           ImVec4(0.450f, 0.800f, 1.000f, 1.00f),
                           ImVec4(0.880f, 0.940f, 1.000f, 0.17f));
    }
}

// ---------------------------------------------------------------------------
// Persistent state (module-local, one GUI)
// ---------------------------------------------------------------------------
namespace detail {
    inline Palette    g_current{};
    inline Palette    g_from{};
    inline Palette    g_to{};
    inline PaletteId  g_target = PaletteId::SmokedGlass;
    inline bool       g_palette_ready = false;
    inline bool       g_glass_composited = true;
    inline float      g_anim_t = 1.0f;
    inline float      g_anim_speed = 6.5f;
    inline float      g_time = 0.0f;
    inline float      g_scan = 0.0f;         // 0..1 scanline sweep
    inline float      g_sidebar_w = 0.0f;    // animated sidebar width
    inline float      g_tab_fade = 1.0f;     // per-tab crossfade
    inline int        g_last_tab = -1;
    inline float      g_content_offset = 0.0f;
    inline float      g_frame_dt = 1.0f / 60.0f;
}

// ---------------------------------------------------------------------------
// Frame lifecycle
// ---------------------------------------------------------------------------
inline void BeginFrame(int active_tab, float dt) {
    if (dt <= 0.0f || dt > 0.25f) dt = 1.0f / 60.0f;
    detail::g_frame_dt = dt;
    detail::g_time += dt;

    if (!detail::g_palette_ready) {
        detail::g_from = detail::g_to = PaletteFor(detail::g_target);
        detail::g_current = detail::g_to;
        detail::g_palette_ready = true;
        detail::g_anim_t = 1.0f;
    }

    if (detail::g_anim_t < 1.0f) {
        detail::g_anim_t = Saturate(detail::g_anim_t + dt * detail::g_anim_speed);
    }

    // Tab crossfade: restart whenever the active tab changes.
    if (active_tab != detail::g_last_tab) {
        detail::g_last_tab = active_tab;
        detail::g_tab_fade = 0.0f;
    }
    if (detail::g_tab_fade < 1.0f) {
        detail::g_tab_fade = Saturate(detail::g_tab_fade + dt * 4.2f);
    }

    // Sidebar slide-in on first frame.
    detail::g_sidebar_w = Approach(detail::g_sidebar_w, 212.0f, 5.5f, dt);

    // Slow scanline sweep, loops continuously.
    detail::g_scan += dt * 0.22f;
    if (detail::g_scan > 1.0f) detail::g_scan -= 1.0f;

    // Content drift: rides the tab fade for a subtle slide-up.
    detail::g_content_offset = (1.0f - EaseOutCubic(detail::g_tab_fade)) * 14.0f;
}

inline void SetPalette(PaletteId id) {
    if (id == detail::g_target && detail::g_palette_ready) return;
    detail::g_from = detail::g_current;
    detail::g_target = id;
    detail::g_to = PaletteFor(id);
    detail::g_anim_t = 0.0f;
}

inline void SetGlassComposited(bool on) { detail::g_glass_composited = on; }
inline bool GlassComposited() { return detail::g_glass_composited; }
inline PaletteId Target() { return detail::g_target; }
inline float AnimT() { return EaseInOutCubic(detail::g_anim_t); }
inline float TabFade() { return detail::g_tab_fade; }
inline float ContentOffset() { return detail::g_content_offset; }
inline float SidebarWidth() { return detail::g_sidebar_w; }
inline float Time() { return detail::g_time; }
inline float Dt() { return detail::g_frame_dt; }

inline const Palette& P() {
    if (!detail::g_palette_ready) {
        detail::g_from = detail::g_to = PaletteFor(detail::g_target);
        detail::g_current = detail::g_to;
        detail::g_palette_ready = true;
    }
    const float t = AnimT();
    detail::g_current.bg           = Lerp(detail::g_from.bg,           detail::g_to.bg,           t);
    detail::g_current.panel        = Lerp(detail::g_from.panel,        detail::g_to.panel,        t);
    detail::g_current.raised       = Lerp(detail::g_from.raised,       detail::g_to.raised,       t);
    detail::g_current.border       = Lerp(detail::g_from.border,       detail::g_to.border,       t);
    detail::g_current.border_hi    = Lerp(detail::g_from.border_hi,    detail::g_to.border_hi,    t);
    detail::g_current.text         = Lerp(detail::g_from.text,         detail::g_to.text,         t);
    detail::g_current.text_dim     = Lerp(detail::g_from.text_dim,     detail::g_to.text_dim,     t);
    detail::g_current.frame        = Lerp(detail::g_from.frame,        detail::g_to.frame,        t);
    detail::g_current.frame_hover  = Lerp(detail::g_from.frame_hover,  detail::g_to.frame_hover,  t);
    detail::g_current.frame_active = Lerp(detail::g_from.frame_active, detail::g_to.frame_active, t);
    detail::g_current.accent       = Lerp(detail::g_from.accent,       detail::g_to.accent,       t);
    detail::g_current.accent_hi    = Lerp(detail::g_from.accent_hi,    detail::g_to.accent_hi,    t);
    detail::g_current.accent_lo    = Lerp(detail::g_from.accent_lo,    detail::g_to.accent_lo,    t);
    detail::g_current.header       = Lerp(detail::g_from.header,       detail::g_to.header,       t);
    detail::g_current.header_hover = Lerp(detail::g_from.header_hover, detail::g_to.header_hover, t);
    detail::g_current.row          = Lerp(detail::g_from.row,          detail::g_to.row,          t);
    detail::g_current.row_alt      = Lerp(detail::g_from.row_alt,      detail::g_to.row_alt,      t);
    detail::g_current.ok           = Lerp(detail::g_from.ok,           detail::g_to.ok,           t);
    detail::g_current.warn         = Lerp(detail::g_from.warn,         detail::g_to.warn,         t);
    detail::g_current.bad          = Lerp(detail::g_from.bad,          detail::g_to.bad,          t);
    detail::g_current.info         = Lerp(detail::g_from.info,         detail::g_to.info,         t);
    return detail::g_current;
}

// Pulsing accent, used for the logo mark and the live status dot.
inline ImVec4 Pulse(float speed = 1.6f, float lo = 0.55f, float hi = 1.0f) {
    const float s = 0.5f + 0.5f * std::sin(detail::g_time * speed);
    return WithAlpha(P().accent, lo + (hi - lo) * s);
}

// ---------------------------------------------------------------------------
// Style application
// ---------------------------------------------------------------------------
inline void ApplyStyle(const Palette& p) {
    ImGuiStyle& style = ImGui::GetStyle();
    style.WindowRounding = 14.0f;
    style.ChildRounding = 16.0f;
    style.FrameRounding = 9.0f;
    style.PopupRounding = 12.0f;
    style.ScrollbarRounding = 10.0f;
    style.GrabRounding = 9.0f;
    style.TabRounding = 9.0f;
    style.WindowBorderSize = 0.0f;
    style.ChildBorderSize = 1.0f;
    style.FrameBorderSize = 1.0f;
    style.PopupBorderSize = 1.0f;
    style.ScrollbarSize = 10.0f;
    style.WindowPadding = ImVec2(16.0f, 14.0f);
    style.FramePadding = ImVec2(12.0f, 7.0f);
    style.ItemSpacing = ImVec2(10.0f, 9.0f);
    style.ItemInnerSpacing = ImVec2(8.0f, 6.0f);
    style.CellPadding = ImVec2(12.0f, 8.0f);

    const float panel_alpha = detail::g_glass_composited ? p.panel.w : (std::max)(p.panel.w, 0.90f);
    const float bg_alpha    = detail::g_glass_composited ? p.bg.w    : 1.0f;
    const float frame_alpha = detail::g_glass_composited ? p.frame.w : (std::max)(p.frame.w, 0.88f);

    ImVec4* c = style.Colors;
    c[ImGuiCol_WindowBg]            = WithAlpha(p.bg, bg_alpha);
    c[ImGuiCol_ChildBg]             = WithAlpha(p.panel, panel_alpha);
    c[ImGuiCol_PopupBg]             = WithAlpha(p.raised, detail::g_glass_composited ? 0.86f : 0.97f);
    c[ImGuiCol_Border]              = p.border;
    c[ImGuiCol_BorderShadow]        = ImVec4(0.0f, 0.0f, 0.0f, 0.16f);
    c[ImGuiCol_Text]                = p.text;
    c[ImGuiCol_TextDisabled]        = p.text_dim;
    c[ImGuiCol_FrameBg]             = WithAlpha(p.frame, frame_alpha);
    c[ImGuiCol_FrameBgHovered]      = WithAlpha(p.frame_hover, (std::min)(1.0f, frame_alpha + 0.12f));
    c[ImGuiCol_FrameBgActive]       = WithAlpha(p.frame_active, (std::min)(1.0f, frame_alpha + 0.18f));
    c[ImGuiCol_CheckMark]           = p.accent_hi;
    c[ImGuiCol_SliderGrab]          = p.accent;
    c[ImGuiCol_SliderGrabActive]    = p.accent_hi;
    c[ImGuiCol_Button]              = WithAlpha(p.frame_hover, (std::min)(1.0f, frame_alpha + 0.10f));
    c[ImGuiCol_ButtonHovered]       = WithAlpha(Lerp(p.frame_hover, p.accent, 0.34f), 0.78f);
    c[ImGuiCol_ButtonActive]        = WithAlpha(p.accent, 0.82f);
    c[ImGuiCol_Header]              = WithAlpha(p.header, 0.56f);
    c[ImGuiCol_HeaderHovered]       = WithAlpha(p.header_hover, 0.72f);
    c[ImGuiCol_HeaderActive]        = WithAlpha(p.accent_lo, 0.85f);
    c[ImGuiCol_Separator]           = WithAlpha(p.border, 0.80f);
    c[ImGuiCol_SeparatorHovered]    = p.accent_lo;
    c[ImGuiCol_SeparatorActive]     = p.accent;
    c[ImGuiCol_ResizeGrip]          = WithAlpha(p.accent, 0.25f);
    c[ImGuiCol_ResizeGripHovered]   = WithAlpha(p.accent, 0.55f);
    c[ImGuiCol_ResizeGripActive]    = p.accent;
    c[ImGuiCol_ScrollbarBg]         = WithAlpha(p.bg, 0.22f);
    c[ImGuiCol_ScrollbarGrab]       = WithAlpha(p.border, 0.55f);
    c[ImGuiCol_ScrollbarGrabHovered]= WithAlpha(p.accent, 0.65f);
    c[ImGuiCol_ScrollbarGrabActive] = p.accent;
    c[ImGuiCol_TableHeaderBg]       = WithAlpha(p.raised, 0.68f);
    c[ImGuiCol_TableBorderStrong]   = WithAlpha(p.border, 0.70f);
    c[ImGuiCol_TableBorderLight]    = WithAlpha(p.border, 0.35f);
    c[ImGuiCol_TableRowBg]          = WithAlpha(p.row, 0.0f);
    c[ImGuiCol_TableRowBgAlt]       = WithAlpha(p.row_alt, 0.36f);
    c[ImGuiCol_ModalWindowDimBg]    = WithAlpha(p.bg, 0.72f);
    c[ImGuiCol_NavHighlight]        = p.accent;
    c[ImGuiCol_TextSelectedBg]      = WithAlpha(p.accent, 0.32f);
}

// Applies the currently interpolated palette to ImGui.
inline void Apply() { ApplyStyle(P()); }

// ---------------------------------------------------------------------------
// Decorative & glassmorphism helpers
// ---------------------------------------------------------------------------
// Paints a frosted glass sheen, subtle recessed rim and top specular highlight
// onto a rounded box (called inside BeginChild or around cards).
inline void GlassChrome(ImDrawList* dl, ImVec2 a, ImVec2 b, float rounding, const Palette& p, float rim_scale = 1.0f) {
    if (!dl || b.x - a.x < 12.0f || b.y - a.y < 12.0f) return;
    const float top_h = (std::min)(52.0f, (b.y - a.y) * 0.42f);
    const ImU32 sheen_top = ImColor(1.0f, 1.0f, 1.0f, 0.048f * rim_scale);
    const ImU32 sheen_bot = ImColor(1.0f, 1.0f, 1.0f, 0.000f);
    dl->AddRectFilledMultiColor(ImVec2(a.x + 3.0f, a.y + 1.0f),
                                ImVec2(b.x - 3.0f, a.y + top_h),
                                sheen_top, sheen_top, sheen_bot, sheen_bot);
    // Crisp top glass rim reflection
    const float rx = (std::min)(rounding, (b.x - a.x) * 0.25f);
    const ImVec4 spec = WithAlpha(p.border_hi, p.border_hi.w * rim_scale);
    dl->AddLine(ImVec2(a.x + rx, a.y + 1.0f),
                ImVec2(b.x - rx, a.y + 1.0f),
                ImColor(spec.x, spec.y, spec.z, spec.w), 1.0f);
    // Subtle outer border reinforcement
    dl->AddRect(a, b, ImColor(p.border.x, p.border.y, p.border.z, p.border.w), rounding, 0, 1.0f);
}

// Draws a rounded frosted glass card container background.
inline void GlassCard(ImDrawList* dl, ImVec2 a, ImVec2 b, float rounding, const Palette& p,
                      ImVec4 tint = ImVec4(0, 0, 0, 0), float tint_mix = 0.0f) {
    if (!dl || b.x - a.x < 8.0f || b.y - a.y < 8.0f) return;
    const ImVec4 base = (tint_mix > 0.001f) ? Lerp(p.raised, WithAlpha(tint, p.raised.w), tint_mix) : p.raised;
    dl->AddRectFilled(ImVec2(a.x, a.y + 2.0f), ImVec2(b.x, b.y + 2.0f), ImColor(0.0f, 0.0f, 0.0f, 0.16f), rounding);
    dl->AddRectFilled(a, b, ImColor(base.x, base.y, base.z, detail::g_glass_composited ? base.w : (std::max)(base.w, 0.85f)), rounding);
    GlassChrome(dl, a, b, rounding, p, 1.05f);
}
// Soft radial glow behind a point. Cheap: a handful of stacked quads.
inline void Glow(ImDrawList* dl, ImVec2 center, float radius, ImVec4 color, int rings = 6) {
    for (int i = rings; i >= 1; --i) {
        const float t = static_cast<float>(i) / static_cast<float>(rings);
        const float r = radius * t;
        const float a = color.w * (1.0f - t) * 0.11f;
        dl->AddCircleFilled(center, r, ImColor(color.x, color.y, color.z, a), 48);
    }
}

// Horizontal scanline that sweeps top-to-bottom across a rect.
inline void Scanline(ImDrawList* dl, ImVec2 a, ImVec2 b, ImVec4 color) {
    const float y = a.y + (b.y - a.y) * detail::g_scan;
    const ImU32 top = ImColor(color.x, color.y, color.z, 0.0f);
    const ImU32 mid = ImColor(color.x, color.y, color.z, color.w);
    const ImU32 bot = ImColor(color.x, color.y, color.z, 0.0f);
    dl->AddRectFilledMultiColor(ImVec2(a.x, y - 26.0f), ImVec2(b.x, y + 26.0f), top, top, mid, mid);
    dl->AddRectFilledMultiColor(ImVec2(a.x, y), ImVec2(b.x, y + 26.0f), mid, mid, bot, bot);
}

// Vertical accent bar with a moving highlight, for the sidebar.
inline void AccentRail(ImDrawList* dl, ImVec2 a, ImVec2 b, ImVec4 base) {
    dl->AddRectFilled(a, b, ImColor(base.x, base.y, base.z, 0.16f), 2.0f);
    const float span = b.y - a.y;
    const float pos = a.y + span * detail::g_scan;
    const float h = span * 0.18f;
    const ImU32 c0 = ImColor(base.x, base.y, base.z, 0.0f);
    const ImU32 c1 = ImColor(base.x, base.y, base.z, 0.75f);
    dl->AddRectFilledMultiColor(ImVec2(a.x, pos - h), ImVec2(b.x, pos),
                                c0, c0, c1, c1);
    dl->AddRectFilledMultiColor(ImVec2(a.x, pos), ImVec2(b.x, pos + h),
                                c1, c1, c0, c0);
}

// Animated underline that grows from the left when a nav item is selected.
inline void NavUnderline(ImDrawList* dl, ImVec2 a, ImVec2 b, ImVec4 color, float t) {
    const float w = (b.x - a.x) * EaseOutCubic(t);
    dl->AddRectFilled(a, ImVec2(a.x + w, b.y), ImColor(color.x, color.y, color.z, color.w), 2.0f);
}

// ---------------------------------------------------------------------------
// Persistence — the chosen palette survives a restart.
// ---------------------------------------------------------------------------
inline std::wstring ThemePath() {
    wchar_t la[MAX_PATH]{};
    DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", la, MAX_PATH);
    std::wstring dir = (n > 0 && n < MAX_PATH) ? std::wstring(la) : L".";
    dir += L"\\QizenSpoofer";
    CreateDirectoryW(dir.c_str(), nullptr);
    return dir + L"\\theme.cfg";
}

inline void Save() {
    HANDLE h = CreateFileW(ThemePath().c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    char buf[16]{};
    const int v = static_cast<int>(detail::g_target);
    const int len = std::snprintf(buf, sizeof(buf), "g%d", v);
    DWORD written = 0;
    WriteFile(h, buf, static_cast<DWORD>(len > 0 ? len : 0), &written, nullptr);
    CloseHandle(h);
}

inline void Load() {
    HANDLE h = CreateFileW(ThemePath().c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    char buf[16]{};
    DWORD read = 0;
    ReadFile(h, buf, sizeof(buf) - 1, &read, nullptr);
    CloseHandle(h);
    // Upgrade legacy theme files (`v*`) to the Smoked Glass default (`g0`).
    if (read >= 2 && buf[0] == 'g' && buf[1] >= '0' && buf[1] <= '9') {
        const int v = buf[1] - '0';
        if (v >= 0 && v < static_cast<int>(PaletteId::Count)) {
            detail::g_target = static_cast<PaletteId>(v);
            detail::g_palette_ready = false;
        }
    }
}

} // namespace theme
