#ifndef QUENTRA_WIN_GUI_HPP
#define QUENTRA_WIN_GUI_HPP

#ifndef NOMINMAX
#define NOMINMAX
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include "../vault/vault_manager.hpp"

namespace quentra_mgr {

int run_gui_app(HINSTANCE hInstance, int nCmdShow) noexcept;

}

#endif
