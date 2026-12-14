use super::*;
use std::{
    cell::RefCell,
    ptr::null_mut,
    sync::mpsc::{channel, Receiver},
    thread,
};
use tokio::sync::oneshot;
use windows_sys::Win32::{
    Foundation::*,
    Graphics::Gdi::*,
    System::LibraryLoader::GetModuleHandleW,
    System::RemoteDesktop::{WTSRegisterSessionNotification, WTSUnRegisterSessionNotification},
    UI::{HiDpi::*, Input::KeyboardAndMouse::EnableWindow, WindowsAndMessaging::*},
};
struct Run {
    stop: oneshot::Sender<()>,
    events: Receiver<String>,
    thread: thread::JoinHandle<()>,
}
#[derive(Default)]
struct App {
    guests: Vec<Guest>,
    active: Option<Run>,
}
thread_local! {static STATE:RefCell<App>=RefCell::default();}
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}
fn local_ip() -> String {
    (|| {
        let s = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
        s.connect("192.0.2.1:9").ok()?;
        Some(s.local_addr().ok()?.ip().to_string())
    })()
    .unwrap_or_default()
}
unsafe fn get(w: HWND, id: i32) -> String {
    let mut buf = [0; 1024];
    let n = GetDlgItemTextW(w, id, buf.as_mut_ptr(), 1024);
    String::from_utf16_lossy(&buf[..n as usize])
}
unsafe fn set(w: HWND, id: i32, s: &str) {
    SetWindowTextW(GetDlgItem(w, id), wide(s).as_ptr());
}
unsafe fn lock(w: HWND, running: bool) {
    for id in 1..=9 {
        EnableWindow(GetDlgItem(w, id), (!running) as _);
    }
    set(
        w,
        10,
        if running {
            "Stop sharing"
        } else {
            "Start hosting"
        },
    );
}
impl App {
    unsafe fn stop(&mut self, w: HWND) {
        if let Some(run) = self.active.take() {
            let _ = run.stop.send(());
            let _ = run.thread.join();
        }
        self.guests.clear();
        SendDlgItemMessageW(w, 7, LB_RESETCONTENT, 0, 0);
        lock(w, false);
        set(w, 12, "");
        set(w, 11, "Stopped   /   Guest access cleared");
    }
    unsafe fn command(&mut self, w: HWND, id: i32) -> Result<()> {
        if self.active.is_some() {
            if id == 10 {
                self.stop(w)
            }
            return Ok(());
        }
        match id {
            6 => {
                let g = Guest::new(get(w, 3).trim(), &get(w, 5), get(w, 4).trim())?;
                ensure!(
                    !self
                        .guests
                        .iter()
                        .any(|u| u.name.eq_ignore_ascii_case(&g.name)),
                    "Use a unique guest name."
                );
                let row = format!("   {}     •     {}", g.name, g.net);
                ensure!(
                    SendDlgItemMessageW(w, 7, LB_ADDSTRING, 0, wide(&row).as_ptr() as _) >= 0,
                    "Could not add guest."
                );
                self.guests.push(g);
                for i in 3..=5 {
                    set(w, i, "")
                }
                set(
                    w,
                    11,
                    "Ready   /   Share guest details privately before starting",
                );
            }
            8 => {
                let i = SendDlgItemMessageW(w, 7, LB_GETCURSEL, 0, 0) as usize;
                ensure!(i < self.guests.len(), "Select a guest first.");
                self.guests.remove(i);
                SendDlgItemMessageW(w, 7, LB_DELETESTRING, i, 0);
            }
            10 => {
                let ip = get(w, 1).trim().parse::<Ipv4Addr>()?;
                let port = get(w, 2).trim().parse::<u16>()?;
                ensure!(
                    ip.is_private() && port >= 1024 && !self.guests.is_empty(),
                    "Enter this PC's private IP, a port from 1024 to 65535 and add a guest."
                );
                let control = SendDlgItemMessageW(w, 9, BM_GETCHECK, 0, 0) == 1;
                if control&&MessageBoxW(w,wide("All allowed guests can operate your signed-in account, including opening files and running apps. Continue?").as_ptr(),wide("Allow full desktop control?").as_ptr(),MB_YESNO|MB_ICONWARNING|MB_DEFBUTTON2)!=IDYES{return Ok(())}
                let guests = self.guests.clone();
                let (stop, cancel) = oneshot::channel();
                let (tx, events) = channel();
                let thread =
                    thread::Builder::new()
                        .stack_size(8 * 1024 * 1024)
                        .spawn(move || {
                            let result = tokio::runtime::Builder::new_current_thread()
                                .enable_all()
                                .build()
                                .map_err(anyhow::Error::from)
                                .and_then(|rt| {
                                    rt.block_on(async{
 tokio::select!{biased; _=cancel=>Ok(()), r=host(ip,port,guests,control,tx.clone())=>r}
 })
                                });
                            if let Err(e) = result {
                                let _ = tx.send(format!("!{e}"));
                            }
                        })?;
                self.active = Some(Run {
                    stop,
                    events,
                    thread,
                });
                set(w, 5, "");
                lock(w, true);
                set(w, 11, "Starting…");
            }
            _ => {}
        }
        Ok(())
    }
    unsafe fn poll(&mut self, w: HWND) {
        let Some(run) = &self.active else { return };
        let mut error = None;
        for event in run.events.try_iter() {
            if let Some(fp) = event.strip_prefix('#') {
                set(w, 12, fp)
            } else if let Some(e) = event.strip_prefix('!') {
                error = Some(e.to_string())
            } else {
                set(w, 11, &event)
            }
        }
        if error.is_some() || run.thread.is_finished() {
            self.stop(w);
            set(
                w,
                11,
                &format!("Stopped   /   {}", error.unwrap_or("Host exited".into())),
            )
        }
    }
}
unsafe extern "system" fn proc(w: HWND, m: u32, a: WPARAM, b: LPARAM) -> LRESULT {
    match m {
        WM_COMMAND if a >> 16 == 0 && matches!(a, 6 | 8 | 10) => {
            STATE.with(|s| {
                if let Ok(mut app) = s.try_borrow_mut() {
                    if let Err(e) = app.command(w, a as _) {
                        set(w, 11, &e.to_string())
                    }
                }
            });
            0
        }
        WM_TIMER => {
            STATE.with(|s| {
                if let Ok(mut app) = s.try_borrow_mut() {
                    app.poll(w)
                }
            });
            0
        }
        WM_WTSSESSION_CHANGE
            if matches!(
                a as u32,
                WTS_SESSION_LOCK | WTS_CONSOLE_DISCONNECT | WTS_REMOTE_DISCONNECT
            ) =>
        {
            STATE.with(|s| {
                if let Ok(mut app) = s.try_borrow_mut() {
                    app.stop(w)
                }
            });
            0
        }
        WM_DESTROY => {
            WTSUnRegisterSessionNotification(w);
            STATE.with(|s| {
                if let Ok(mut app) = s.try_borrow_mut() {
                    app.stop(w)
                }
            });
            PostQuitMessage(0);
            0
        }
        WM_CTLCOLORSTATIC => {
            let dc = a as HDC;
            SetTextColor(
                dc,
                match GetDlgCtrlID(b as HWND) {
                    11 | 20 => 0x665800,
                    _ => 0x493529,
                },
            );
            SetBkColor(dc, 0xffffff);
            GetStockObject(WHITE_BRUSH) as _
        }
        _ => DefWindowProcW(w, m, a, b),
    }
}
pub fn run() {
    unsafe {
        SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_SYSTEM_AWARE);
        let scale = |v: i32| v * GetDpiForSystem() as i32 / 96;
        let instance = GetModuleHandleW(null_mut());
        let class = wide("GpdtRdpHost");
        let wc = WNDCLASSW {
            lpfnWndProc: Some(proc),
            hInstance: instance,
            lpszClassName: class.as_ptr(),
            hCursor: LoadCursorW(null_mut(), IDC_ARROW),
            hbrBackground: GetStockObject(WHITE_BRUSH),
            ..Default::default()
        };
        RegisterClassW(&wc);
        let style = WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
        let mut r = RECT {
            right: scale(660),
            bottom: scale(555),
            ..Default::default()
        };
        AdjustWindowRect(&mut r, style, 0);
        let w = CreateWindowExW(
            0,
            class.as_ptr(),
            wide("GPDT RDP   •   LAN host").as_ptr(),
            style,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            r.right - r.left,
            r.bottom - r.top,
            null_mut(),
            null_mut(),
            instance,
            null_mut(),
        );
        if w.is_null() {
            return;
        }
        let font = |sz, weight| {
            CreateFontW(
                -scale(sz),
                0,
                0,
                0,
                weight,
                0,
                0,
                0,
                1,
                0,
                0,
                5,
                0,
                wide("Segoe UI").as_ptr(),
            )
        };
        let regular = font(15, 400);
        let bold = font(16, 600);
        let title = font(27, 650);
        let small = font(13, 400);
        let item = |id: i32, kind: &str, text: &str, x, y, width, height, flags: u32, f: HFONT| {
            let h = CreateWindowExW(
                0,
                wide(kind).as_ptr(),
                wide(text).as_ptr(),
                WS_CHILD | WS_VISIBLE | flags,
                scale(x),
                scale(y),
                scale(width),
                scale(height),
                w,
                id as _,
                instance,
                null_mut(),
            );
            SendMessageW(h, WM_SETFONT, f as _, 1);
        };
        let label = |text: &str, x, y, width| item(0, "STATIC", text, x, y, width, 22, 0, regular);
        let edit = |id, text: &str, x, y, width| {
            item(
                id,
                "EDIT",
                text,
                x,
                y,
                width,
                28,
                WS_BORDER
                    | WS_TABSTOP
                    | ES_AUTOHSCROLL as u32
                    | if id == 5 { ES_PASSWORD as u32 } else { 0 },
                regular,
            )
        };
        item(20, "STATIC", "Remote desktop", 26, 18, 350, 42, 0, title);
        item(
            10,
            "BUTTON",
            "Start hosting",
            464,
            19,
            170,
            40,
            WS_TABSTOP,
            bold,
        );
        item(
            11,
            "STATIC",
            "Offline   /   Add a guest to begin",
            27,
            66,
            610,
            39,
            0,
            bold,
        );
        label("This PC’s LAN address", 27, 109, 205);
        label("TCP port", 252, 109, 95);
        edit(1, &local_ip(), 27, 133, 205);
        edit(2, "3390", 252, 133, 95);
        item(
            9,
            "BUTTON",
            " Allow keyboard and mouse",
            371,
            130,
            262,
            32,
            WS_TABSTOP | BS_AUTOCHECKBOX as u32,
            regular,
        );
        item(21, "STATIC", "Guest access", 27, 187, 185, 25, 0, bold);
        label(
            "One connection at a time   /   Private networks only",
            240,
            187,
            395,
        );
        label("Guest name", 27, 224, 136);
        label("Client IP or CIDR", 176, 224, 180);
        label("Password (14–64)", 369, 224, 164);
        edit(3, "", 27, 248, 136);
        edit(4, "", 176, 248, 180);
        edit(5, "", 369, 248, 160);
        item(6, "BUTTON", "Add", 541, 247, 93, 30, WS_TABSTOP, regular);
        item(
            7,
            "LISTBOX",
            "",
            27,
            291,
            502,
            94,
            WS_BORDER | WS_TABSTOP | WS_VSCROLL | LBS_NOINTEGRALHEIGHT as u32,
            regular,
        );
        item(8, "BUTTON", "Remove", 541, 291, 93, 31, WS_TABSTOP, regular);
        label(
            "Stopping clears all guests. Use unique passwords unrelated to Windows.",
            27,
            395,
            610,
        );
        item(
            22,
            "STATIC",
            "Certificate SHA-256",
            27,
            437,
            604,
            23,
            0,
            bold,
        );
        item(
            12,
            "EDIT",
            "",
            27,
            462,
            607,
            25,
            WS_BORDER | WS_TABSTOP | ES_READONLY as u32 | ES_AUTOHSCROLL as u32,
            small,
        );
        item(
            23,
            "STATIC",
            "Guests see your signed-in desktop. Close private windows before sharing.",
            27,
            507,
            610,
            28,
            0,
            regular,
        );
        if WTSRegisterSessionNotification(w, 0) == 0 {
            MessageBoxW(w,wide("Cannot monitor session locks. Please try again after Windows finishes starting.").as_ptr(),wide("GPDT RDP").as_ptr(),MB_ICONERROR);
            return;
        }
        SetTimer(w, 1, 250, None);
        ShowWindow(w, SW_SHOW);
        let mut msg = MSG::default();
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            if IsDialogMessageW(w, &msg) == 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }
}
