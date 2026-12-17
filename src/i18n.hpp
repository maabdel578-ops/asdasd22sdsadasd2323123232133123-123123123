// i18n.hpp — English-only string helper kept for source compatibility.
// The UI, logs and reports ship in English; the active language is fixed to EN
// so older call sites cannot switch the interface to another language.
#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <Windows.h>

#include <string>

namespace i18n {

enum class Lang { EN = 0, TR = 1 };

inline Lang g_lang = Lang::EN;

// Always returns the English source string.
inline const char* T(const char* en, const char* /*tr*/) {
    return en;
}

inline void Save() {}
inline void Load() { g_lang = Lang::EN; }

} // namespace i18n
