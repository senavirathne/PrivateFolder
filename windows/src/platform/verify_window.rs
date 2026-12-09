//! The "Verify it's you" window, the counterpart of the Mac app's Touch ID window. WinBio
//! only gives a touch to the app whose window has focus, so this window stays in front
//! while a worker thread waits for the reader. It shows no name, only the fingerprint
//! symbol, "Verify it's you" and Cancel.

use super::reader::{self, Touch, Unit};
use crate::fingerprints::Enrollment;
use crate::flow::Verification;
use crate::messages::{TRY_AGAIN, VERIFY_TITLE};
use std::ffi::c_void;
use std::time::{Duration, Instant};
use windows::Win32::Devices::BiometricFramework::WinBioCancel;
use windows::Win32::Foundation::{COLORREF, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows::Win32::Graphics::Dwm::{DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND, DwmSetWindowAttribute};
use windows::Win32::Graphics::Gdi::{
    BeginPaint, COLOR_WINDOW, CreateFontIndirectW, CreateSolidBrush, DT_CENTER, DT_NOPREFIX, DT_SINGLELINE,
    DT_VCENTER, DeleteObject, DrawTextW, Ellipse, EndPaint, FW_BOLD, FW_NORMAL, FillRect, GetStockObject,
    GetSysColorBrush, HDC, HFONT, InvalidateRect, LOGFONTW, NULL_PEN, PAINTSTRUCT, SelectObject, SetBkMode,
    SetTextColor, TRANSPARENT,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::HiDpi::GetDpiForSystem;
use windows::Win32::UI::Input::KeyboardAndMouse::SetFocus;
use windows::Win32::UI::WindowsAndMessaging::{
    BS_PUSHBUTTON, CREATESTRUCTW, CS_DROPSHADOW, CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW,
    GWLP_USERDATA, GetClientRect, GetMessageW, GetWindowLongPtrW, HMENU, IDC_ARROW, IDCANCEL, IsDialogMessageW,
    LoadCursorW, MSG, PostMessageW, PostQuitMessage, RegisterClassExW, SPI_GETWORKAREA, SW_SHOW,
    SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS, SendMessageW, SetForegroundWindow, SetWindowLongPtrW, ShowWindow,
    SystemParametersInfoW, TranslateMessage, WINDOW_EX_STYLE, WINDOW_STYLE, WM_APP, WM_COMMAND, WM_CREATE,
    WM_DESTROY, WM_NCCREATE, WM_PAINT, WM_SETFONT, WNDCLASSEXW, WS_CHILD, WS_EX_CONTROLPARENT, WS_EX_TOOLWINDOW,
    WS_EX_TOPMOST, WS_POPUP, WS_TABSTOP, WS_VISIBLE,
};
use windows::core::{HRESULT, w};

/// Touches that don't match before the window closes, like Touch ID's tries.
const ATTEMPTS: u32 = 3;
/// "Fingerprint" in the Segoe MDL2 Assets font.
const FINGERPRINT_GLYPH: &str = "\u{E928}";

/// Posted by the worker: WPARAM is the kind, LPARAM the unit and finger for a match.
const TOUCH: u32 = WM_APP + 1;
const MATCHED: usize = 1;
const TRY: usize = 2;
const NOT_MATCHED: usize = 3;
const CANCELLED: usize = 4;
const FAILED: usize = 5;

struct State {
    session: u32,
    units: Vec<Unit>,
    result: Option<Verification>,
    /// The reader's error code when the result is `Failed`, for the device check.
    failure: Option<HRESULT>,
    status: Option<&'static str>,
    dpi: u32,
    title_font: HFONT,
    status_font: HFONT,
    button_font: HFONT,
    glyph_font: HFONT,
}

impl State {
    fn new(session: u32, units: Vec<Unit>) -> Self {
        let dpi = unsafe { GetDpiForSystem() };
        State {
            session,
            units,
            result: None,
            failure: None,
            status: None,
            dpi,
            title_font: font("Segoe UI", 12, FW_BOLD.0, dpi),
            status_font: font("Segoe UI", 9, FW_NORMAL.0, dpi),
            button_font: font("Segoe UI", 9, FW_NORMAL.0, dpi),
            glyph_font: font("Segoe MDL2 Assets", 30, FW_NORMAL.0, dpi),
        }
    }
}

impl Drop for State {
    fn drop(&mut self) {
        for font in [self.title_font, self.status_font, self.button_font, self.glyph_font] {
            let _ = unsafe { DeleteObject(font.into()) };
        }
    }
}

/// Shows the window until this user's finger matches or the user gives up.
pub fn verify(sid: &[u8], units: &[Unit]) -> Verification {
    verify_reporting(sid, units).0
}

/// Like `verify`, and also returns the reader's error code when it fails.
pub fn verify_reporting(sid: &[u8], units: &[Unit]) -> (Verification, Option<HRESULT>) {
    let session = match reader::open_session() {
        Ok(session) => session,
        Err(error) => return (Verification::Failed, Some(error.code())),
    };
    let state = Box::into_raw(Box::new(State::new(session.0, units.to_vec())));
    let window = match unsafe { create_window(state) } {
        Ok(window) => window,
        Err(error) => {
            drop(unsafe { Box::from_raw(state) });
            return (Verification::Failed, Some(error.code()));
        }
    };
    let worker = {
        let (session, sid, window) = (session.0, sid.to_vec(), window.0 as isize);
        std::thread::spawn(move || wait_for_touches(session, &sid, HWND(window as *mut c_void)))
    };
    unsafe { run_until_closed(window) };
    let mut state = unsafe { Box::from_raw(state) };
    let result = (state.result.take().unwrap_or(Verification::Cancelled), state.failure);
    drop(state);
    // A worker still waiting for a touch is cancelled; give it a moment to return.
    if !worker.is_finished() {
        let _ = unsafe { WinBioCancel(session.0) };
        let deadline = Instant::now() + Duration::from_secs(2);
        while !worker.is_finished() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    if worker.is_finished() {
        let _ = worker.join();
        drop(session);
    } else {
        // Closing the session under a waiting worker isn't safe; the app exits soon anyway.
        std::mem::forget(session);
    }
    result
}

fn wait_for_touches(session: u32, sid: &[u8], window: HWND) {
    let mut misses = 0;
    loop {
        let (kind, payload) = match reader::identify(session, sid) {
            Touch::Matched { unit, finger } => (MATCHED, ((unit as isize) << 8) | finger as isize),
            Touch::NotMatched => {
                misses += 1;
                (if misses >= ATTEMPTS { NOT_MATCHED } else { TRY }, 0)
            }
            Touch::Unreadable => (TRY, 0),
            Touch::Cancelled => (CANCELLED, 0),
            Touch::Failed(code) => (FAILED, code.0 as isize),
        };
        let _ = unsafe { PostMessageW(Some(window), TOUCH, WPARAM(kind), LPARAM(payload)) };
        if kind != TRY {
            return;
        }
    }
}

unsafe fn create_window(state: *mut State) -> windows::core::Result<HWND> {
    unsafe {
        let instance = GetModuleHandleW(None)?;
        let class = w!("FingerprintWindow");
        let class_info = WNDCLASSEXW {
            cbSize: size_of::<WNDCLASSEXW>() as u32,
            style: CS_DROPSHADOW,
            lpfnWndProc: Some(window_proc),
            hInstance: instance.into(),
            hCursor: LoadCursorW(None, IDC_ARROW)?,
            hbrBackground: GetSysColorBrush(COLOR_WINDOW),
            lpszClassName: class,
            ..Default::default()
        };
        // Already registered when the window opens a second time; that's fine.
        RegisterClassExW(&class_info);
        let dpi = (*state).dpi;
        let (width, height) = (scale(300, dpi), scale(236, dpi));
        let mut work = RECT::default();
        let _ = SystemParametersInfoW(SPI_GETWORKAREA, 0, Some((&raw mut work).cast()), SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0));
        let x = work.left + (work.right - work.left - width) / 2;
        let y = work.top + (work.bottom - work.top - height) / 2;
        let window = CreateWindowExW(
            WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_CONTROLPARENT,
            class,
            w!(""),
            WS_POPUP,
            x,
            y,
            width,
            height,
            None,
            None,
            Some(instance.into()),
            Some(state as *const c_void),
        )?;
        let corner = DWMWCP_ROUND;
        let _ = DwmSetWindowAttribute(window, DWMWA_WINDOW_CORNER_PREFERENCE, (&raw const corner).cast(), size_of_val(&corner) as u32);
        let _ = ShowWindow(window, SW_SHOW);
        let _ = SetForegroundWindow(window);
        Ok(window)
    }
}

unsafe fn run_until_closed(window: HWND) {
    unsafe {
        let mut message = MSG::default();
        while GetMessageW(&mut message, None, 0, 0).0 > 0 {
            // Handles Tab, and Esc as Cancel.
            if !IsDialogMessageW(window, &message).as_bool() {
                let _ = TranslateMessage(&message);
                DispatchMessageW(&message);
            }
        }
    }
}

unsafe extern "system" fn window_proc(window: HWND, message: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    unsafe {
        if message == WM_NCCREATE {
            let create = &*(lparam.0 as *const CREATESTRUCTW);
            SetWindowLongPtrW(window, GWLP_USERDATA, create.lpCreateParams as isize);
            return DefWindowProcW(window, message, wparam, lparam);
        }
        let state = GetWindowLongPtrW(window, GWLP_USERDATA) as *mut State;
        let Some(state) = state.as_mut() else {
            return DefWindowProcW(window, message, wparam, lparam);
        };
        match message {
            WM_CREATE => {
                add_cancel_button(window, state);
                LRESULT(0)
            }
            WM_PAINT => {
                paint(window, state);
                LRESULT(0)
            }
            WM_COMMAND if (wparam.0 & 0xffff) as i32 == IDCANCEL.0 => {
                let _ = WinBioCancel(state.session);
                finish(window, state, Verification::Cancelled);
                LRESULT(0)
            }
            TOUCH => {
                on_touch(window, state, wparam.0, lparam.0);
                LRESULT(0)
            }
            WM_DESTROY => {
                PostQuitMessage(0);
                LRESULT(0)
            }
            _ => DefWindowProcW(window, message, wparam, lparam),
        }
    }
}

unsafe fn on_touch(window: HWND, state: &mut State, kind: usize, payload: isize) {
    match kind {
        TRY => {
            state.status = Some(TRY_AGAIN);
            let _ = unsafe { InvalidateRect(Some(window), None, true) };
        }
        MATCHED => {
            let (unit, finger) = ((payload >> 8) as u32, (payload & 0xff) as u8);
            let result = match state.units.iter().find(|candidate| candidate.id == unit) {
                Some(found) => Verification::Matched(Enrollment { sensor: found.sensor.clone(), finger }),
                None => Verification::Failed,
            };
            unsafe { finish(window, state, result) };
        }
        NOT_MATCHED => unsafe { finish(window, state, Verification::NotMatched) },
        CANCELLED => unsafe { finish(window, state, Verification::Cancelled) },
        _ => {
            state.failure = Some(HRESULT(payload as i32));
            unsafe { finish(window, state, Verification::Failed) };
        }
    }
}

unsafe fn finish(window: HWND, state: &mut State, result: Verification) {
    if state.result.is_none() {
        state.result = Some(result);
    }
    let _ = unsafe { DestroyWindow(window) };
}

unsafe fn add_cancel_button(window: HWND, state: &State) {
    unsafe {
        let dpi = state.dpi;
        let (width, height) = (scale(220, dpi), scale(32, dpi));
        let mut client = RECT::default();
        let _ = GetClientRect(window, &mut client);
        let x = (client.right - width) / 2;
        let y = client.bottom - height - scale(20, dpi);
        let instance = GetModuleHandleW(None).ok().map(Into::into);
        let style = WS_CHILD | WS_VISIBLE | WS_TABSTOP | WINDOW_STYLE(BS_PUSHBUTTON as u32);
        let id = HMENU(IDCANCEL.0 as usize as *mut c_void);
        if let Ok(button) = CreateWindowExW(WINDOW_EX_STYLE(0), w!("BUTTON"), w!("Cancel"), style, x, y, width, height, Some(window), Some(id), instance, None) {
            SendMessageW(button, WM_SETFONT, Some(WPARAM(state.button_font.0 as usize)), Some(LPARAM(1)));
            let _ = SetFocus(Some(button));
        }
    }
}

unsafe fn paint(window: HWND, state: &State) {
    unsafe {
        let mut paint = PAINTSTRUCT::default();
        let dc = BeginPaint(window, &mut paint);
        let mut client = RECT::default();
        let _ = GetClientRect(window, &mut client);
        FillRect(dc, &client, GetSysColorBrush(COLOR_WINDOW));

        let dpi = state.dpi;
        let (size, top, center) = (scale(76, dpi), scale(28, dpi), client.right / 2);
        let mut circle = RECT { left: center - size / 2, top, right: center + size / 2, bottom: top + size };
        let brush = CreateSolidBrush(rgb(0x1A, 0x7F, 0xE0));
        let old_brush = SelectObject(dc, brush.into());
        let old_pen = SelectObject(dc, GetStockObject(NULL_PEN));
        let _ = Ellipse(dc, circle.left, circle.top, circle.right, circle.bottom);
        SelectObject(dc, old_pen);
        SelectObject(dc, old_brush);
        let _ = DeleteObject(brush.into());

        SetBkMode(dc, TRANSPARENT);
        SetTextColor(dc, rgb(0xFF, 0xFF, 0xFF));
        draw(dc, state.glyph_font, FINGERPRINT_GLYPH, &mut circle);

        SetTextColor(dc, rgb(0x1F, 0x29, 0x37));
        let mut title = RECT { left: 0, top: circle.bottom + scale(14, dpi), right: client.right, bottom: circle.bottom + scale(40, dpi) };
        draw(dc, state.title_font, VERIFY_TITLE, &mut title);
        if let Some(status) = state.status {
            SetTextColor(dc, rgb(0x6B, 0x72, 0x80));
            let mut line = RECT { left: 0, top: title.bottom, right: client.right, bottom: title.bottom + scale(22, dpi) };
            draw(dc, state.status_font, status, &mut line);
        }
        let _ = EndPaint(window, &paint);
    }
}

unsafe fn draw(dc: HDC, font: HFONT, text: &str, rect: &mut RECT) {
    unsafe {
        let old = SelectObject(dc, font.into());
        let mut text: Vec<u16> = text.encode_utf16().collect();
        DrawTextW(dc, &mut text, rect, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
        SelectObject(dc, old);
    }
}

fn font(face: &str, points: i32, weight: u32, dpi: u32) -> HFONT {
    let mut logfont = LOGFONTW { lfHeight: -(points * dpi as i32 / 72), lfWeight: weight as i32, ..Default::default() };
    for (slot, unit) in logfont.lfFaceName.iter_mut().take(31).zip(face.encode_utf16()) {
        *slot = unit;
    }
    unsafe { CreateFontIndirectW(&logfont) }
}

const fn rgb(red: u8, green: u8, blue: u8) -> COLORREF {
    COLORREF(red as u32 | (green as u32) << 8 | (blue as u32) << 16)
}

fn scale(value: i32, dpi: u32) -> i32 {
    value * dpi as i32 / 96
}
