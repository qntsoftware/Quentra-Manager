#include "ui/win_gui.hpp"

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, PWSTR, int nCmdShow) {
    return quentra_mgr::run_gui_app(hInstance, nCmdShow);
}
