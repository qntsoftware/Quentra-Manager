#include "win_gui.hpp"

#include <commctrl.h>
#include <dwmapi.h>

#include <algorithm>
#include <cstring>
#include <string>
#include <vector>

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "dwmapi.lib")

namespace quentra_mgr {

namespace {

constexpr wchar_t WINDOW_CLASS_NAME[] = L"QuentraManagerMainWnd";
constexpr wchar_t LIST_CLASS_NAME[]   = L"QuentraManagerListCtrl";

constexpr int ID_EDIT_MASTER        = 1001;
constexpr int ID_EDIT_MASTER_CONF   = 1002;
constexpr int ID_BTN_UNLOCK         = 1003;
constexpr int ID_BTN_LOCK           = 1004;
constexpr int ID_EDIT_SITE          = 1005;
constexpr int ID_EDIT_USER          = 1006;
constexpr int ID_EDIT_PASS          = 1007;
constexpr int ID_EDIT_EXP           = 1008;
constexpr int ID_BTN_SAVE           = 1009;
constexpr int ID_EDIT_SEARCH        = 1010;
constexpr int ID_BTN_TOGGLE_INPUT   = 1011;
constexpr int ID_LIST_CANVAS        = 1012;

constexpr UINT_PTR TIMER_REVEAL_ID  = 2001u;
constexpr UINT_PTR TIMER_CLIP_ID    = 2002u;

constexpr COLORREF COL_BG           = RGB(14, 18, 26);
constexpr COLORREF COL_PANEL        = RGB(22, 28, 40);
constexpr COLORREF COL_CARD         = RGB(28, 36, 52);
constexpr COLORREF COL_CARD_HOVER   = RGB(34, 44, 63);
constexpr COLORREF COL_INPUT_BG     = RGB(17, 22, 33);
constexpr COLORREF COL_BORDER       = RGB(48, 60, 84);
constexpr COLORREF COL_TEXT         = RGB(236, 241, 250);
constexpr COLORREF COL_MUTED        = RGB(148, 163, 184);
constexpr COLORREF COL_ACCENT       = RGB(56, 189, 248);
constexpr COLORREF COL_ACCENT_DARK  = RGB(14, 116, 144);
constexpr COLORREF COL_SUCCESS      = RGB(52, 211, 153);
constexpr COLORREF COL_DANGER       = RGB(248, 113, 113);
constexpr COLORREF COL_WARN         = RGB(251, 191, 36);

std::wstring utf8_to_wide(const std::string &s) {
    if (s.empty()) {
        return L"";
    }
    const int needed = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (needed <= 0) {
        return L"";
    }
    std::wstring w(static_cast<size_t>(needed), L'\0');
    (void)MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), needed);
    return w;
}

std::string wide_to_utf8(const std::wstring &w) {
    if (w.empty()) {
        return "";
    }
    const int needed = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) {
        return "";
    }
    std::string s(static_cast<size_t>(needed), '\0');
    (void)WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), s.data(), needed, nullptr, nullptr);
    return s;
}

std::string read_edit_utf8(HWND hwnd) {
    const int len = GetWindowTextLengthW(hwnd);
    if (len <= 0) {
        return "";
    }
    std::wstring w(static_cast<size_t>(len) + 1u, L'\0');
    const int copied = GetWindowTextW(hwnd, w.data(), len + 1);
    if (copied <= 0) {
        quentra_secure_zero(w.data(), w.size() * sizeof(wchar_t));
        return "";
    }
    w.resize(static_cast<size_t>(copied));
    std::string utf8 = wide_to_utf8(w);
    quentra_secure_zero(w.data(), w.size() * sizeof(wchar_t));
    return utf8;
}

void wipe_edit_control(HWND hwnd) {
    const int len = GetWindowTextLengthW(hwnd);
    if (len > 0) {
        std::wstring blanks(static_cast<size_t>(len), L' ');
        SetWindowTextW(hwnd, blanks.c_str());
    }
    SetWindowTextW(hwnd, L"");
}

bool contains_icase(const std::string &haystack, const std::string &needle) {
    if (needle.empty()) {
        return true;
    }
    const std::wstring wh = utf8_to_wide(haystack);
    const std::wstring wn = utf8_to_wide(needle);
    if (wn.size() > wh.size()) {
        return false;
    }
    for (size_t i = 0u; i + wn.size() <= wh.size(); ++i) {
        if (_wcsnicmp(wh.c_str() + i, wn.c_str(), wn.size()) == 0) {
            return true;
        }
    }
    return false;
}

struct CardHitRects {
    std::string id;
    RECT card{};
    RECT view_btn{};
    RECT copy_btn{};
    RECT del_btn{};
};

struct AppState {
    HINSTANCE hinst = nullptr;
    HWND hwnd = nullptr;
    HFONT font_title = nullptr;
    HFONT font_bold = nullptr;
    HFONT font_regular = nullptr;
    HFONT font_mono = nullptr;
    HFONT font_small = nullptr;
    HBRUSH br_bg = nullptr;
    HBRUSH br_panel = nullptr;
    HBRUSH br_input = nullptr;

    HWND lbl_master = nullptr;
    HWND edit_master = nullptr;
    HWND lbl_master_conf = nullptr;
    HWND edit_master_conf = nullptr;
    HWND btn_unlock = nullptr;
    HWND btn_lock = nullptr;

    HWND lbl_site = nullptr;
    HWND edit_site = nullptr;
    HWND lbl_user = nullptr;
    HWND edit_user = nullptr;
    HWND lbl_pass = nullptr;
    HWND edit_pass = nullptr;
    HWND btn_toggle_input = nullptr;
    HWND lbl_exp = nullptr;
    HWND edit_exp = nullptr;
    HWND btn_save = nullptr;

    HWND edit_search = nullptr;
    HWND list_canvas = nullptr;

    VaultManager vault;
    std::vector<VaultEntryView> filtered_entries;
    std::vector<CardHitRects> hit_rects;
    int scroll_y = 0;
    int content_height = 0;

    std::string revealed_id;
    std::string revealed_password;
    std::string revealed_explanation;
    int reveal_seconds_left = 0;
    uint32_t revealed_planets = 0u;
    uint32_t revealed_repr_len = 0u;

    std::wstring last_copied_clip;
    std::wstring status_banner = L"Vault locked. Bidirectional sandbox active.";
    bool status_error = false;
    bool input_masked = true;
};

void clear_revealed(AppState *app) noexcept {
    if (app == nullptr) {
        return;
    }
    if (!app->revealed_password.empty()) {
        quentra_secure_zero(app->revealed_password.data(), app->revealed_password.size());
        app->revealed_password.clear();
    }
    if (!app->revealed_explanation.empty()) {
        quentra_secure_zero(app->revealed_explanation.data(), app->revealed_explanation.size());
        app->revealed_explanation.clear();
    }
    app->revealed_id.clear();
    app->reveal_seconds_left = 0;
    app->revealed_planets = 0u;
    app->revealed_repr_len = 0u;
    if (app->hwnd != nullptr) {
        KillTimer(app->hwnd, TIMER_REVEAL_ID);
    }
}

void copy_to_clipboard(AppState *app, const std::string &utf8) {
    if (app == nullptr || utf8.empty()) {
        return;
    }
    const std::wstring w = utf8_to_wide(utf8);
    if (w.empty()) {
        return;
    }
    if (OpenClipboard(app->hwnd) == FALSE) {
        return;
    }
    EmptyClipboard();
    const size_t bytes = (w.size() + 1u) * sizeof(wchar_t);
    HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (hMem != nullptr) {
        void *dst = GlobalLock(hMem);
        if (dst != nullptr) {
            std::memcpy(dst, w.c_str(), bytes);
            GlobalUnlock(hMem);
            SetClipboardData(CF_UNICODETEXT, hMem);
        } else {
            GlobalFree(hMem);
        }
    }
    CloseClipboard();

    if (!app->last_copied_clip.empty()) {
        quentra_secure_zero(app->last_copied_clip.data(), app->last_copied_clip.size() * sizeof(wchar_t));
    }
    app->last_copied_clip = w;
    SetTimer(app->hwnd, TIMER_CLIP_ID, 15000u, nullptr);
    app->status_banner = L"Password copied to clipboard (auto-clears in 15s).";
    app->status_error = false;
}

void clear_clipboard_if_ours(AppState *app) {
    if (app == nullptr || app->last_copied_clip.empty()) {
        return;
    }
    if (OpenClipboard(app->hwnd) != FALSE) {
        HANDLE hData = GetClipboardData(CF_UNICODETEXT);
        if (hData != nullptr) {
            const wchar_t *cur = static_cast<const wchar_t *>(GlobalLock(hData));
            if (cur != nullptr) {
                const bool same = (app->last_copied_clip == cur);
                GlobalUnlock(hData);
                if (same) {
                    EmptyClipboard();
                }
            }
        }
        CloseClipboard();
    }
    quentra_secure_zero(app->last_copied_clip.data(), app->last_copied_clip.size() * sizeof(wchar_t));
    app->last_copied_clip.clear();
    KillTimer(app->hwnd, TIMER_CLIP_ID);
}

void refresh_filtered_list(AppState *app) {
    if (app == nullptr) {
        return;
    }
    const std::string query = app->edit_search ? read_edit_utf8(app->edit_search) : "";
    app->filtered_entries.clear();
    for (const auto &e : app->vault.entries()) {
        if (contains_icase(e.site, query) || contains_icase(e.username, query)) {
            app->filtered_entries.push_back(e);
        }
    }
    if (app->list_canvas != nullptr) {
        InvalidateRect(app->list_canvas, nullptr, TRUE);
    }
}

void sync_ui_visibility(AppState *app) {
    if (app == nullptr) {
        return;
    }
    const bool unlocked = app->vault.is_unlocked();
    const bool exists = app->vault.vault_exists();

    const int auth_show = unlocked ? SW_HIDE : SW_SHOW;
    const int conf_show = (!unlocked && !exists) ? SW_SHOW : SW_HIDE;
    const int main_show = unlocked ? SW_SHOW : SW_HIDE;

    ShowWindow(app->lbl_master, auth_show);
    ShowWindow(app->edit_master, auth_show);
    ShowWindow(app->lbl_master_conf, conf_show);
    ShowWindow(app->edit_master_conf, conf_show);
    ShowWindow(app->btn_unlock, auth_show);
    SetWindowTextW(app->btn_unlock, exists ? L"Unlock Vault" : L"Initialize Vault");

    ShowWindow(app->btn_lock, main_show);
    ShowWindow(app->lbl_site, main_show);
    ShowWindow(app->edit_site, main_show);
    ShowWindow(app->lbl_user, main_show);
    ShowWindow(app->edit_user, main_show);
    ShowWindow(app->lbl_pass, main_show);
    ShowWindow(app->edit_pass, main_show);
    ShowWindow(app->btn_toggle_input, main_show);
    ShowWindow(app->lbl_exp, main_show);
    ShowWindow(app->edit_exp, main_show);
    ShowWindow(app->btn_save, main_show);
    ShowWindow(app->edit_search, main_show);
    ShowWindow(app->list_canvas, main_show);

    InvalidateRect(app->hwnd, nullptr, TRUE);
}

void layout_controls(AppState *app) {
    if (app == nullptr || app->hwnd == nullptr) {
        return;
    }
    RECT rc{};
    GetClientRect(app->hwnd, &rc);
    const int w = rc.right - rc.left;
    const int h = rc.bottom - rc.top;

    const int top_bar_h = 64;
    const int footer_h = 34;

    MoveWindow(app->btn_lock, w - 134, 16, 114, 32, TRUE);

    const int auth_w = 400;
    const int auth_x = (w - auth_w) / 2;
    const int auth_y = (h - 240) / 2;
    MoveWindow(app->lbl_master, auth_x, auth_y, auth_w, 22, TRUE);
    MoveWindow(app->edit_master, auth_x, auth_y + 26, auth_w, 32, TRUE);
    MoveWindow(app->lbl_master_conf, auth_x, auth_y + 72, auth_w, 22, TRUE);
    MoveWindow(app->edit_master_conf, auth_x, auth_y + 98, auth_w, 32, TRUE);
    const int btn_y = app->vault.vault_exists() ? (auth_y + 76) : (auth_y + 148);
    MoveWindow(app->btn_unlock, auth_x, btn_y, auth_w, 38, TRUE);

    const int pad = 20;
    const int left_w = 330;
    const int body_y = top_bar_h + 18;
    const int body_h = std::max(240, h - body_y - footer_h - 14);

    int cy = body_y + 42;
    const int fx = pad + 18;
    const int fw = left_w - 36;
    MoveWindow(app->lbl_site, fx, cy, fw, 20, TRUE); cy += 22;
    MoveWindow(app->edit_site, fx, cy, fw, 30, TRUE); cy += 42;
    MoveWindow(app->lbl_user, fx, cy, fw, 20, TRUE); cy += 22;
    MoveWindow(app->edit_user, fx, cy, fw, 30, TRUE); cy += 42;
    MoveWindow(app->lbl_pass, fx, cy, fw, 20, TRUE); cy += 22;
    MoveWindow(app->edit_pass, fx, cy, fw - 66, 30, TRUE);
    MoveWindow(app->btn_toggle_input, fx + fw - 60, cy, 60, 30, TRUE); cy += 42;
    MoveWindow(app->lbl_exp, fx, cy, fw, 20, TRUE); cy += 22;
    const int exp_h = std::max(64, body_y + body_h - cy - 64);
    MoveWindow(app->edit_exp, fx, cy, fw, exp_h, TRUE);
    MoveWindow(app->btn_save, fx, body_y + body_h - 50, fw, 36, TRUE);

    const int right_x = pad + left_w + 18;
    const int right_w = std::max(260, w - right_x - pad);
    MoveWindow(app->edit_search, right_x + 16, body_y + 40, right_w - 32, 30, TRUE);
    MoveWindow(app->list_canvas, right_x + 16, body_y + 82, right_w - 32, std::max(120, body_h - 96), TRUE);
}

void draw_rounded_box(HDC hdc, const RECT &r, COLORREF fill, COLORREF border, int radius = 10) {
    HPEN pen = CreatePen(PS_SOLID, 1, border);
    HBRUSH br = CreateSolidBrush(fill);
    HGDIOBJ old_pen = SelectObject(hdc, pen);
    HGDIOBJ old_br = SelectObject(hdc, br);
    RoundRect(hdc, r.left, r.top, r.right, r.bottom, radius, radius);
    SelectObject(hdc, old_br);
    SelectObject(hdc, old_pen);
    DeleteObject(br);
    DeleteObject(pen);
}

void draw_pill(HDC hdc, HFONT font, const RECT &r, const std::wstring &txt, COLORREF bg, COLORREF fg, COLORREF border) {
    draw_rounded_box(hdc, r, bg, border, 8);
    HGDIOBJ old_font = SelectObject(hdc, font);
    SetBkMode(hdc, TRANSPARENT);
    SetTextColor(hdc, fg);
    RECT tr = r;
    DrawTextW(hdc, txt.c_str(), static_cast<int>(txt.size()), &tr, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    SelectObject(hdc, old_font);
}

void update_list_scrollbar(AppState *app, int view_h) {
    if (app == nullptr || app->list_canvas == nullptr) {
        return;
    }
    const int max_scroll = std::max(0, app->content_height - view_h);
    if (app->scroll_y > max_scroll) {
        app->scroll_y = max_scroll;
    }
    if (app->scroll_y < 0) {
        app->scroll_y = 0;
    }
    SCROLLINFO si{};
    si.cbSize = sizeof(si);
    si.fMask = SIF_RANGE | SIF_PAGE | SIF_POS;
    si.nMin = 0;
    si.nMax = std::max(0, app->content_height - 1);
    si.nPage = static_cast<UINT>(std::max(1, view_h));
    si.nPos = app->scroll_y;
    SetScrollInfo(app->list_canvas, SB_VERT, &si, TRUE);
}

void paint_list_canvas(AppState *app, HWND hwnd) {
    PAINTSTRUCT ps{};
    HDC hdc = BeginPaint(hwnd, &ps);
    RECT rc{};
    GetClientRect(hwnd, &rc);
    const int w = rc.right - rc.left;
    const int h = rc.bottom - rc.top;

    HDC mem = CreateCompatibleDC(hdc);
    HBITMAP bmp = CreateCompatibleBitmap(hdc, std::max(1, w), std::max(1, h));
    HGDIOBJ old_bmp = SelectObject(mem, bmp);

    HBRUSH bg = CreateSolidBrush(COL_PANEL);
    FillRect(mem, &rc, bg);
    DeleteObject(bg);

    app->hit_rects.clear();
    int y = 4 - app->scroll_y;
    int total_h = 4;

    if (app->filtered_entries.empty()) {
        HGDIOBJ old_f = SelectObject(mem, app->font_regular);
        SetBkMode(mem, TRANSPARENT);
        SetTextColor(mem, COL_MUTED);
        RECT empty_r{16, 24, w - 16, 120};
        const wchar_t *msg = app->vault.entries().empty()
                                 ? L"No encrypted records in password/ yet.\nAdd a record on the left form."
                                 : L"No records match your filter.";
        DrawTextW(mem, msg, -1, &empty_r, DT_LEFT | DT_WORDBREAK);
        SelectObject(mem, old_f);
    } else {
        for (const auto &e : app->filtered_entries) {
            const bool is_revealed = (app->revealed_id == e.id);
            const int card_h = is_revealed ? (app->revealed_explanation.empty() ? 130 : 158) : 104;

            RECT card{4, y, w - 8, y + card_h};
            CardHitRects hit;
            hit.id = e.id;
            hit.card = card;

            if (card.bottom >= 0 && card.top <= h) {
                draw_rounded_box(mem, card, is_revealed ? COL_CARD_HOVER : COL_CARD,
                                 is_revealed ? COL_ACCENT_DARK : COL_BORDER, 10);

                SetBkMode(mem, TRANSPARENT);
                const std::wstring wsite = utf8_to_wide(e.site);
                const std::wstring wuser = L"username: " + utf8_to_wide(e.username);

                HGDIOBJ old_f = SelectObject(mem, app->font_bold);
                SetTextColor(mem, COL_TEXT);
                RECT r_site{card.left + 16, card.top + 12, card.right - 160, card.top + 36};
                DrawTextW(mem, wsite.c_str(), static_cast<int>(wsite.size()), &r_site, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

                if (e.has_explanation) {
                    RECT r_note{card.right - 152, card.top + 13, card.right - 88, card.top + 33};
                    draw_pill(mem, app->font_small, r_note, L"note", RGB(30, 58, 138), COL_ACCENT, COL_BORDER);
                }

                RECT r_del{card.right - 78, card.top + 12, card.right - 14, card.top + 34};
                draw_pill(mem, app->font_small, r_del, L"Delete", RGB(69, 24, 34), COL_DANGER, RGB(127, 29, 29));
                hit.del_btn = r_del;

                SelectObject(mem, app->font_regular);
                SetTextColor(mem, COL_MUTED);
                RECT r_user{card.left + 16, card.top + 38, card.right - 16, card.top + 60};
                DrawTextW(mem, wuser.c_str(), static_cast<int>(wuser.size()), &r_user, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

                if (!is_revealed) {
                    SelectObject(mem, app->font_regular);
                    SetTextColor(mem, COL_MUTED);
                    RECT r_plbl{card.left + 16, card.top + 66, card.left + 104, card.top + 90};
                    DrawTextW(mem, L"password:", 9, &r_plbl, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

                    RECT r_click{card.left + 106, card.top + 65, card.left + 236, card.top + 91};
                    draw_pill(mem, app->font_bold, r_click, L"click to view", RGB(16, 48, 66), COL_ACCENT, COL_ACCENT_DARK);
                    hit.view_btn = r_click;
                } else {
                    const std::wstring wpwd = L"password: " + utf8_to_wide(app->revealed_password);
                    SelectObject(mem, app->font_mono);
                    SetTextColor(mem, COL_SUCCESS);
                    RECT r_pval{card.left + 16, card.top + 66, card.right - 168, card.top + 90};
                    DrawTextW(mem, wpwd.c_str(), static_cast<int>(wpwd.size()), &r_pval, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

                    RECT r_copy{card.right - 160, card.top + 64, card.right - 96, card.top + 90};
                    draw_pill(mem, app->font_small, r_copy, L"Copy", RGB(20, 62, 52), COL_SUCCESS, RGB(16, 185, 129));
                    hit.copy_btn = r_copy;

                    const std::wstring hide_txt = L"Hide (" + std::to_wstring(app->reveal_seconds_left) + L"s)";
                    RECT r_hide{card.right - 88, card.top + 64, card.right - 14, card.top + 90};
                    draw_pill(mem, app->font_small, r_hide, hide_txt, RGB(35, 45, 65), COL_TEXT, COL_BORDER);
                    hit.view_btn = r_hide;

                    if (!app->revealed_explanation.empty()) {
                        SelectObject(mem, app->font_small);
                        SetTextColor(mem, COL_MUTED);
                        const std::wstring wexp = L"explanation: " + utf8_to_wide(app->revealed_explanation);
                        RECT r_exp{card.left + 16, card.top + 96, card.right - 16, card.top + 122};
                        DrawTextW(mem, wexp.c_str(), static_cast<int>(wexp.size()), &r_exp, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
                    }

                    SelectObject(mem, app->font_small);
                    SetTextColor(mem, COL_ACCENT);
                    const std::wstring orb_txt = L"1000ms Orbital Key | planets=" +
                                                 std::to_wstring(app->revealed_planets) +
                                                 L" | repr=" +
                                                 std::to_wstring(app->revealed_repr_len) + L"B | WASM+ASM verified";
                    RECT r_orb{card.left + 16, card.bottom - 26, card.right - 16, card.bottom - 8};
                    DrawTextW(mem, orb_txt.c_str(), static_cast<int>(orb_txt.size()), &r_orb, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
                }
                SelectObject(mem, old_f);
            }

            app->hit_rects.push_back(hit);
            y += card_h + 10;
            total_h += card_h + 10;
        }
    }

    app->content_height = total_h;
    update_list_scrollbar(app, h);

    BitBlt(hdc, 0, 0, w, h, mem, 0, 0, SRCCOPY);
    SelectObject(mem, old_bmp);
    DeleteObject(bmp);
    DeleteDC(mem);
    EndPaint(hwnd, &ps);
}

void handle_click_to_view(AppState *app, const std::string &id) {
    if (app == nullptr) {
        return;
    }
    if (app->revealed_id == id) {
        clear_revealed(app);
        app->status_banner = L"Password masked and wiped from display buffer.";
        app->status_error = false;
        InvalidateRect(app->list_canvas, nullptr, TRUE);
        return;
    }

    clear_revealed(app);
    RevealedSecret secret;
    const quentra_status_t st = app->vault.reveal_entry_orbital(id, secret);
    if (st != QUENTRA_OK) {
        app->status_banner = (st == QUENTRA_ERR_DEFENSE_LOCKED)
                                 ? L"Adaptive Defense LOCKED session due to integrity failure."
                                 : L"Verify-Before-Decrypt or 1000ms Orbital Key verification failed.";
        app->status_error = true;
        if (app->vault.is_defense_locked()) {
            app->vault.lock_vault();
            sync_ui_visibility(app);
        }
        InvalidateRect(app->hwnd, nullptr, TRUE);
        return;
    }

    app->revealed_id = id;
    app->revealed_password = secret.password;
    app->revealed_explanation = secret.explanation;
    app->revealed_planets = secret.orbital_planets;
    app->revealed_repr_len = secret.orbital_repr_len;
    app->reveal_seconds_left = 10;
    SetTimer(app->hwnd, TIMER_REVEAL_ID, 1000u, nullptr);

    app->status_banner = L"Verified via QTR1 + 1000ms Orbital Key + WASM + x64 ASM.";
    app->status_error = false;
    InvalidateRect(app->list_canvas, nullptr, TRUE);
    InvalidateRect(app->hwnd, nullptr, TRUE);
}

LRESULT CALLBACK ListCanvasProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    auto *app = reinterpret_cast<AppState *>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    switch (msg) {
        case WM_PAINT:
            if (app != nullptr) {
                paint_list_canvas(app, hwnd);
                return 0;
            }
            break;
        case WM_ERASEBKGND:
            return 1;
        case WM_VSCROLL: {
            if (app == nullptr) {
                break;
            }
            RECT rc{};
            GetClientRect(hwnd, &rc);
            const int page = rc.bottom - rc.top;
            const int code = LOWORD(wParam);
            int pos = app->scroll_y;
            if (code == SB_LINEUP) pos -= 36;
            else if (code == SB_LINEDOWN) pos += 36;
            else if (code == SB_PAGEUP) pos -= page;
            else if (code == SB_PAGEDOWN) pos += page;
            else if (code == SB_THUMBTRACK || code == SB_THUMBPOSITION) pos = HIWORD(wParam);
            app->scroll_y = std::clamp(pos, 0, std::max(0, app->content_height - page));
            InvalidateRect(hwnd, nullptr, FALSE);
            return 0;
        }
        case WM_MOUSEWHEEL: {
            if (app == nullptr) {
                break;
            }
            RECT rc{};
            GetClientRect(hwnd, &rc);
            const int page = static_cast<int>(rc.bottom - rc.top);
            const int delta = GET_WHEEL_DELTA_WPARAM(wParam);
            app->scroll_y = std::clamp<int>(
                app->scroll_y - (delta / 120) * 48,
                0,
                std::max<int>(0, app->content_height - page)
            );
            InvalidateRect(hwnd, nullptr, FALSE);
            return 0;
        }
        case WM_LBUTTONUP: {
            if (app == nullptr) {
                break;
            }
            const POINT pt{static_cast<LONG>(LOWORD(lParam)), static_cast<LONG>(HIWORD(lParam))};
            for (const auto &hit : app->hit_rects) {
                if (PtInRect(&hit.del_btn, pt)) {
                    if (app->revealed_id == hit.id) {
                        clear_revealed(app);
                    }
                    if (app->vault.delete_entry(hit.id) == QUENTRA_OK) {
                        app->status_banner = L"Encrypted record shredded and deleted from password/.";
                        app->status_error = false;
                        refresh_filtered_list(app);
                    }
                    InvalidateRect(app->hwnd, nullptr, TRUE);
                    return 0;
                }
                if (PtInRect(&hit.copy_btn, pt) && app->revealed_id == hit.id) {
                    copy_to_clipboard(app, app->revealed_password);
                    InvalidateRect(app->hwnd, nullptr, TRUE);
                    return 0;
                }
                if (PtInRect(&hit.view_btn, pt)) {
                    handle_click_to_view(app, hit.id);
                    return 0;
                }
            }
            return 0;
        }
        default:
            break;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

void handle_unlock_or_init(AppState *app) {
    std::string pass = read_edit_utf8(app->edit_master);
    if (pass.empty()) {
        app->status_banner = L"Master passphrase cannot be empty.";
        app->status_error = true;
        InvalidateRect(app->hwnd, nullptr, TRUE);
        return;
    }

    quentra_status_t st = QUENTRA_OK;
    if (!app->vault.vault_exists()) {
        std::string conf = read_edit_utf8(app->edit_master_conf);
        const bool match = (pass.size() == conf.size() &&
                            quentra_ct_memcmp(pass.data(), conf.data(), pass.size()) == 0);
        if (!conf.empty()) {
            quentra_secure_zero(conf.data(), conf.size());
        }
        if (!match) {
            quentra_secure_zero(pass.data(), pass.size());
            app->status_banner = L"Master passphrases do not match.";
            app->status_error = true;
            InvalidateRect(app->hwnd, nullptr, TRUE);
            return;
        }
        st = app->vault.initialize_vault(pass);
    } else {
        st = app->vault.unlock_vault(pass);
    }

    quentra_secure_zero(pass.data(), pass.size());
    wipe_edit_control(app->edit_master);
    wipe_edit_control(app->edit_master_conf);

    if (st == QUENTRA_OK) {
        app->status_banner = L"Vault unlocked. Plaintext passwords remain sealed until click-to-view.";
        app->status_error = false;
        refresh_filtered_list(app);
        sync_ui_visibility(app);
        layout_controls(app);
    } else if (st == QUENTRA_ERR_DEFENSE_LOCKED) {
        app->status_banner = L"Adaptive Defense LOCKED vault after repeated authentication failures.";
        app->status_error = true;
    } else {
        app->status_banner = L"Authentication failed (Verify-Before-Decrypt rejected).";
        app->status_error = true;
    }
    InvalidateRect(app->hwnd, nullptr, TRUE);
}

void handle_save_entry(AppState *app) {
    std::string site = read_edit_utf8(app->edit_site);
    std::string user = read_edit_utf8(app->edit_user);
    std::string pass = read_edit_utf8(app->edit_pass);
    std::string exp  = read_edit_utf8(app->edit_exp);

    if (site.empty() || user.empty() || pass.empty()) {
        if (!pass.empty()) {
            quentra_secure_zero(pass.data(), pass.size());
        }
        app->status_banner = L"site, username, and password are required (explanation is optional).";
        app->status_error = true;
        InvalidateRect(app->hwnd, nullptr, TRUE);
        return;
    }

    const quentra_status_t st = app->vault.add_entry(site, user, pass, exp, nullptr);
    quentra_secure_zero(pass.data(), pass.size());
    if (!exp.empty()) {
        quentra_secure_zero(exp.data(), exp.size());
    }

    if (st == QUENTRA_OK) {
        SetWindowTextW(app->edit_site, L"");
        SetWindowTextW(app->edit_user, L"");
        wipe_edit_control(app->edit_pass);
        SetWindowTextW(app->edit_exp, L"");
        app->status_banner = L"Encrypted via Quentra 1024-bit Mesh + WASM + x64 ASM into password/.";
        app->status_error = false;
        refresh_filtered_list(app);
    } else {
        app->status_banner = L"Failed to seal and store record into password/.";
        app->status_error = true;
    }
    InvalidateRect(app->hwnd, nullptr, TRUE);
}

void paint_main_window(AppState *app, HWND hwnd) {
    PAINTSTRUCT ps{};
    HDC hdc = BeginPaint(hwnd, &ps);
    RECT rc{};
    GetClientRect(hwnd, &rc);
    const int w = rc.right - rc.left;
    const int h = rc.bottom - rc.top;

    HBRUSH bg = CreateSolidBrush(COL_BG);
    FillRect(hdc, &rc, bg);
    DeleteObject(bg);

    RECT top_bar{0, 0, w, 64};
    HBRUSH tb_br = CreateSolidBrush(COL_PANEL);
    FillRect(hdc, &top_bar, tb_br);
    DeleteObject(tb_br);

    HPEN line_pen = CreatePen(PS_SOLID, 1, COL_BORDER);
    HGDIOBJ old_p = SelectObject(hdc, line_pen);
    MoveToEx(hdc, 0, 64, nullptr);
    LineTo(hdc, w, 64);
    SelectObject(hdc, old_p);
    DeleteObject(line_pen);

    SetBkMode(hdc, TRANSPARENT);
    HGDIOBJ old_f = SelectObject(hdc, app->font_title);
    SetTextColor(hdc, COL_TEXT);
    RECT r_title{20, 10, 260, 40};
    DrawTextW(hdc, L"QUENTRA-MANAGER", -1, &r_title, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    SelectObject(hdc, app->font_small);
    SetTextColor(hdc, COL_MUTED);
    RECT r_sub{20, 38, 360, 56};
    DrawTextW(hdc, L"QTR1 | Verify-Before-Decrypt | 1024-bit Mesh | 1s Orbital Key", -1, &r_sub, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    const VaultTelemetry tel = app->vault.telemetry();
    const bool sbx_ok = tel.sandbox.vault_dir_jailed && tel.sandbox.child_process_blocked;
    RECT p_sbx{375, 18, 535, 44};
    draw_pill(hdc, app->font_small, p_sbx,
              sbx_ok ? L"SANDBOX: 2-WAY" : L"SANDBOX: PARTIAL",
              RGB(19, 46, 40), sbx_ok ? COL_SUCCESS : COL_WARN, COL_BORDER);

    RECT p_wasm{545, 18, 675, 44};
    draw_pill(hdc, app->font_small, p_wasm,
              tel.wasm_ready ? L"WASM: ISOLATED" : L"WASM: OFF",
              RGB(23, 37, 84), tel.wasm_ready ? COL_ACCENT : COL_DANGER, COL_BORDER);

    const wchar_t *def_txt = L"DEFENSE: NORMAL";
    COLORREF def_col = COL_SUCCESS;
    if (tel.defense_level == QUENTRA_DEFENSE_ELEVATED) {
        def_txt = L"DEFENSE: ELEVATED";
        def_col = COL_WARN;
    } else if (tel.defense_level == QUENTRA_DEFENSE_ROTATE) {
        def_txt = L"DEFENSE: ROTATE";
        def_col = COL_WARN;
    } else if (tel.defense_level == QUENTRA_DEFENSE_LOCKED) {
        def_txt = L"DEFENSE: LOCKED";
        def_col = COL_DANGER;
    }
    RECT p_def{685, 18, 835, 44};
    draw_pill(hdc, app->font_small, p_def, def_txt, RGB(35, 30, 45), def_col, COL_BORDER);

    if (!app->vault.is_unlocked()) {
        const int auth_w = 440;
        const int auth_x = (w - auth_w) / 2;
        const int auth_y = (h - 240) / 2 - 64;
        const int box_h = app->vault.vault_exists() ? 220 : 288;
        RECT auth_card{auth_x, auth_y, auth_x + auth_w, auth_y + box_h};
        draw_rounded_box(hdc, auth_card, COL_PANEL, COL_BORDER, 12);

        SelectObject(hdc, app->font_bold);
        SetTextColor(hdc, COL_TEXT);
        RECT hdr{auth_x + 20, auth_y + 18, auth_x + auth_w - 20, auth_y + 46};
        DrawTextW(hdc,
                  app->vault.vault_exists() ? L"Unlock Quentra Password Vault" : L"Initialize New Quentra Vault",
                  -1, &hdr, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    } else {
        const int pad = 20;
        const int left_w = 330;
        const int body_y = 64 + 18;
        const int body_h = std::max(240, h - body_y - 34 - 14);
        RECT left_card{pad, body_y, pad + left_w, body_y + body_h};
        draw_rounded_box(hdc, left_card, COL_PANEL, COL_BORDER, 12);

        SelectObject(hdc, app->font_bold);
        SetTextColor(hdc, COL_TEXT);
        RECT lhdr{pad + 18, body_y + 12, pad + left_w - 18, body_y + 36};
        DrawTextW(hdc, L"New Password Entry", -1, &lhdr, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        const int right_x = pad + left_w + 18;
        const int right_w = std::max(260, w - right_x - pad);
        RECT right_card{right_x, body_y, right_x + right_w, body_y + body_h};
        draw_rounded_box(hdc, right_card, COL_PANEL, COL_BORDER, 12);

        const std::wstring rhdr_txt = L"Saved Passwords (" + std::to_wstring(app->filtered_entries.size()) + L")";
        RECT rhdr{right_x + 16, body_y + 12, right_x + right_w - 16, body_y + 36};
        DrawTextW(hdc, rhdr_txt.c_str(), static_cast<int>(rhdr_txt.size()), &rhdr, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    }

    RECT r_foot{20, h - 28, w - 20, h - 6};
    SelectObject(hdc, app->font_small);
    SetTextColor(hdc, app->status_error ? COL_DANGER : COL_MUTED);
    DrawTextW(hdc, app->status_banner.c_str(), static_cast<int>(app->status_banner.size()),
              &r_foot, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

    SelectObject(hdc, old_f);
    EndPaint(hwnd, &ps);
}

void create_child_controls(AppState *app, HWND hwnd) {
    app->lbl_master = CreateWindowExW(0, L"STATIC", L"Master Passphrase:", WS_CHILD, 0, 0, 100, 20, hwnd, nullptr, app->hinst, nullptr);
    app->edit_master = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_TABSTOP | ES_AUTOHSCROLL | ES_PASSWORD, 0, 0, 100, 28, hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(ID_EDIT_MASTER)), app->hinst, nullptr);
    app->lbl_master_conf = CreateWindowExW(0, L"STATIC", L"Confirm Master Passphrase:", WS_CHILD, 0, 0, 100, 20, hwnd, nullptr, app->hinst, nullptr);
    app->edit_master_conf = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_TABSTOP | ES_AUTOHSCROLL | ES_PASSWORD, 0, 0, 100, 28, hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(ID_EDIT_MASTER_CONF)), app->hinst, nullptr);
    app->btn_unlock = CreateWindowExW(0, L"BUTTON", L"Unlock Vault", WS_CHILD | WS_TABSTOP | BS_DEFPUSHBUTTON, 0, 0, 100, 34, hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(ID_BTN_UNLOCK)), app->hinst, nullptr);
    app->btn_lock = CreateWindowExW(0, L"BUTTON", L"Lock Vault", WS_CHILD | WS_TABSTOP | BS_PUSHBUTTON, 0, 0, 100, 30, hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(ID_BTN_LOCK)), app->hinst, nullptr);

    app->lbl_site = CreateWindowExW(0, L"STATIC", L"site:", WS_CHILD, 0, 0, 100, 20, hwnd, nullptr, app->hinst, nullptr);
    app->edit_site = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_TABSTOP | ES_AUTOHSCROLL, 0, 0, 100, 28, hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(ID_EDIT_SITE)), app->hinst, nullptr);
    app->lbl_user = CreateWindowExW(0, L"STATIC", L"username:", WS_CHILD, 0, 0, 100, 20, hwnd, nullptr, app->hinst, nullptr);
    app->edit_user = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_TABSTOP | ES_AUTOHSCROLL, 0, 0, 100, 28, hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(ID_EDIT_USER)), app->hinst, nullptr);
    app->lbl_pass = CreateWindowExW(0, L"STATIC", L"password:", WS_CHILD, 0, 0, 100, 20, hwnd, nullptr, app->hinst, nullptr);
    app->edit_pass = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_TABSTOP | ES_AUTOHSCROLL | ES_PASSWORD, 0, 0, 100, 28, hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(ID_EDIT_PASS)), app->hinst, nullptr);
    app->btn_toggle_input = CreateWindowExW(0, L"BUTTON", L"Show", WS_CHILD | WS_TABSTOP | BS_PUSHBUTTON, 0, 0, 60, 28, hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(ID_BTN_TOGGLE_INPUT)), app->hinst, nullptr);
    app->lbl_exp = CreateWindowExW(0, L"STATIC", L"explanation (optional):", WS_CHILD, 0, 0, 100, 20, hwnd, nullptr, app->hinst, nullptr);
    app->edit_exp = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_TABSTOP | ES_MULTILINE | ES_AUTOVSCROLL | WS_VSCROLL, 0, 0, 100, 64, hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(ID_EDIT_EXP)), app->hinst, nullptr);
    app->btn_save = CreateWindowExW(0, L"BUTTON", L"Save Encrypted Entry", WS_CHILD | WS_TABSTOP | BS_PUSHBUTTON, 0, 0, 100, 34, hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(ID_BTN_SAVE)), app->hinst, nullptr);

    app->edit_search = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_TABSTOP | ES_AUTOHSCROLL, 0, 0, 100, 28, hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(ID_EDIT_SEARCH)), app->hinst, nullptr);
    SendMessageW(app->edit_search, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"Filter by site or username..."));
    SendMessageW(app->edit_site, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"youtube.com"));
    SendMessageW(app->edit_user, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"deneme"));

    app->list_canvas = CreateWindowExW(0, LIST_CLASS_NAME, L"", WS_CHILD | WS_VSCROLL, 0, 0, 100, 100, hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(ID_LIST_CANVAS)), app->hinst, nullptr);
    SetWindowLongPtrW(app->list_canvas, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(app));

    HWND ctrls[] = {
        app->lbl_master, app->edit_master, app->lbl_master_conf, app->edit_master_conf,
        app->btn_unlock, app->btn_lock, app->lbl_site, app->edit_site,
        app->lbl_user, app->edit_user, app->lbl_pass, app->edit_pass,
        app->btn_toggle_input, app->lbl_exp, app->edit_exp, app->btn_save,
        app->edit_search
    };
    for (HWND c : ctrls) {
        SendMessageW(c, WM_SETFONT, reinterpret_cast<WPARAM>(app->font_regular), TRUE);
    }
    SendMessageW(app->btn_unlock, WM_SETFONT, reinterpret_cast<WPARAM>(app->font_bold), TRUE);
    SendMessageW(app->btn_save, WM_SETFONT, reinterpret_cast<WPARAM>(app->font_bold), TRUE);
}

LRESULT CALLBACK MainWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    auto *app = reinterpret_cast<AppState *>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    switch (msg) {
        case WM_CREATE: {
            auto *cs = reinterpret_cast<CREATESTRUCTW *>(lParam);
            app = static_cast<AppState *>(cs->lpCreateParams);
            app->hwnd = hwnd;
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(app));

            const BOOL dark = TRUE;
            (void)DwmSetWindowAttribute(hwnd, 20, &dark, sizeof(dark));

            app->font_title = CreateFontW(22, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI");
            app->font_bold = CreateFontW(16, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI");
            app->font_regular = CreateFontW(15, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI");
            app->font_mono = CreateFontW(15, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, FIXED_PITCH | FF_MODERN, L"Consolas");
            app->font_small = CreateFontW(13, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI");

            app->br_bg = CreateSolidBrush(COL_BG);
            app->br_panel = CreateSolidBrush(COL_PANEL);
            app->br_input = CreateSolidBrush(COL_INPUT_BG);

            create_child_controls(app, hwnd);
            app->vault.bind_window(hwnd);
            sync_ui_visibility(app);
            layout_controls(app);
            return 0;
        }
        case WM_SIZE:
            if (app != nullptr) {
                layout_controls(app);
                InvalidateRect(hwnd, nullptr, TRUE);
            }
            return 0;
        case WM_GETMINMAXINFO: {
            auto *mmi = reinterpret_cast<MINMAXINFO *>(lParam);
            mmi->ptMinTrackSize.x = 820;
            mmi->ptMinTrackSize.y = 560;
            return 0;
        }
        case WM_CTLCOLORSTATIC: {
            if (app != nullptr) {
                HDC hdc = reinterpret_cast<HDC>(wParam);
                SetTextColor(hdc, COL_MUTED);
                SetBkColor(hdc, COL_PANEL);
                return reinterpret_cast<LRESULT>(app->br_panel);
            }
            break;
        }
        case WM_CTLCOLOREDIT: {
            if (app != nullptr) {
                HDC hdc = reinterpret_cast<HDC>(wParam);
                SetTextColor(hdc, COL_TEXT);
                SetBkColor(hdc, COL_INPUT_BG);
                return reinterpret_cast<LRESULT>(app->br_input);
            }
            break;
        }
        case WM_COMMAND: {
            if (app == nullptr) {
                break;
            }
            const int id = LOWORD(wParam);
            const int code = HIWORD(wParam);
            if (id == ID_BTN_UNLOCK && code == BN_CLICKED) {
                handle_unlock_or_init(app);
                return 0;
            }
            if (id == ID_BTN_LOCK && code == BN_CLICKED) {
                clear_revealed(app);
                clear_clipboard_if_ours(app);
                app->vault.lock_vault();
                app->filtered_entries.clear();
                app->status_banner = L"Vault locked. Session keys wiped from RAM.";
                app->status_error = false;
                sync_ui_visibility(app);
                layout_controls(app);
                return 0;
            }
            if (id == ID_BTN_SAVE && code == BN_CLICKED) {
                handle_save_entry(app);
                return 0;
            }
            if (id == ID_BTN_TOGGLE_INPUT && code == BN_CLICKED) {
                app->input_masked = !app->input_masked;
                SendMessageW(app->edit_pass, EM_SETPASSWORDCHAR, app->input_masked ? static_cast<WPARAM>(L'\u25CF') : 0u, 0);
                SetWindowTextW(app->btn_toggle_input, app->input_masked ? L"Show" : L"Hide");
                InvalidateRect(app->edit_pass, nullptr, TRUE);
                return 0;
            }
            if (id == ID_EDIT_SEARCH && code == EN_CHANGE) {
                refresh_filtered_list(app);
                return 0;
            }
            break;
        }
        case WM_TIMER: {
            if (app == nullptr) {
                break;
            }
            if (wParam == TIMER_REVEAL_ID) {
                if (app->reveal_seconds_left > 1) {
                    --app->reveal_seconds_left;
                } else {
                    clear_revealed(app);
                    app->status_banner = L"Reveal timeout elapsed. Password re-masked and wiped.";
                    app->status_error = false;
                }
                InvalidateRect(app->list_canvas, nullptr, TRUE);
                InvalidateRect(app->hwnd, nullptr, TRUE);
                return 0;
            }
            if (wParam == TIMER_CLIP_ID) {
                clear_clipboard_if_ours(app);
                InvalidateRect(app->hwnd, nullptr, TRUE);
                return 0;
            }
            break;
        }
        case WM_PAINT:
            if (app != nullptr) {
                paint_main_window(app, hwnd);
                return 0;
            }
            break;
        case WM_DESTROY:
            if (app != nullptr) {
                clear_revealed(app);
                clear_clipboard_if_ours(app);
                app->vault.lock_vault();
                if (app->font_title) DeleteObject(app->font_title);
                if (app->font_bold) DeleteObject(app->font_bold);
                if (app->font_regular) DeleteObject(app->font_regular);
                if (app->font_mono) DeleteObject(app->font_mono);
                if (app->font_small) DeleteObject(app->font_small);
                if (app->br_bg) DeleteObject(app->br_bg);
                if (app->br_panel) DeleteObject(app->br_panel);
                if (app->br_input) DeleteObject(app->br_input);
            }
            PostQuitMessage(0);
            return 0;
        default:
            break;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

}

int run_gui_app(HINSTANCE hInstance, int nCmdShow) noexcept {
    (void)SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);

    INITCOMMONCONTROLSEX icc{};
    icc.dwSize = sizeof(icc);
    icc.dwICC = ICC_STANDARD_CLASSES;
    (void)InitCommonControlsEx(&icc);

    AppState app;
    app.hinst = hInstance;
    if (app.vault.startup() != QUENTRA_OK) {
        MessageBoxW(nullptr, L"Failed to initialize Quentra sandbox or WASM runtime.", L"Quentra-Manager", MB_ICONERROR | MB_OK);
        return 1;
    }

    WNDCLASSEXW list_wc{};
    list_wc.cbSize = sizeof(list_wc);
    list_wc.lpfnWndProc = ListCanvasProc;
    list_wc.hInstance = hInstance;
    list_wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    list_wc.lpszClassName = LIST_CLASS_NAME;
    RegisterClassExW(&list_wc);

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = MainWndProc;
    wc.hInstance = hInstance;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hIcon = LoadIconW(nullptr, IDI_SHIELD);
    wc.lpszClassName = WINDOW_CLASS_NAME;
    RegisterClassExW(&wc);

    HWND hwnd = CreateWindowExW(
        0,
        WINDOW_CLASS_NAME,
        L"Quentra-Manager | Sandboxed Password Vault",
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT,
        CW_USEDEFAULT,
        1020,
        700,
        nullptr,
        nullptr,
        hInstance,
        &app
    );
    if (hwnd == nullptr) {
        return 1;
    }

    ShowWindow(hwnd, nCmdShow);
    UpdateWindow(hwnd);

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        if (msg.message == WM_KEYDOWN && msg.wParam == VK_RETURN) {
            if (!app.vault.is_unlocked()) {
                handle_unlock_or_init(&app);
                continue;
            }
        }
        if (IsDialogMessageW(hwnd, &msg) == FALSE) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    return static_cast<int>(msg.wParam);
}

}
