use super::*;
use crate::access::{Role, Rule};
use crate::grants::Id;
use secrecy::ExposeSecret;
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
    heartbeat: std::sync::Arc<std::sync::Mutex<Instant>>,
}
#[derive(Default)]
struct App {
    book: Shared,
    active: Option<Run>,
    pending: Option<Id>,
    shown: Option<Id>,
    message: String,
    last_rows: Vec<String>,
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
unsafe fn enabled(w: HWND, id: i32, on: bool) {
    EnableWindow(GetDlgItem(w, id), on as _);
}
unsafe fn reading(w: HWND) -> Option<usize> {
    let row = SendDlgItemMessageW(w, 7, LB_GETCURSEL, 0, 0);
    (row >= 0).then_some(row as usize)
}
impl App {
    unsafe fn stop(&mut self, w: HWND) {
        if let Ok(mut b) = self.book.lock() {
            b.rows.clear()
        }
        if let Some(run) = self.active.take() {
            let _ = run.stop.send(());
        }
        self.book = Shared::default();
        self.pending = None;
        self.shown = None;
        self.last_rows.clear();
        self.message = "Stopped   /   All tickets cleared".into();
        set(w, 12, "");
        set(w, 5, "");
        SendDlgItemMessageW(w, 7, LB_RESETCONTENT, 0, 0);
        SendDlgItemMessageW(w, 9, BM_SETCHECK, 0, 0);
        for i in [1, 2, 3, 4, 6, 9] {
            enabled(w, i, true)
        }
        for i in [13, 14, 15] {
            enabled(w, i, false)
        }
        set(w, 10, "Start hosting");
        set(w, 11, &self.message);
    }
    unsafe fn command(&mut self, w: HWND, id: i32) -> Result<()> {
        if id == 10 && self.active.is_some() {
            self.stop(w);
            return Ok(());
        }
        if matches!(id, 13..=15) {
            let Some(ticket) = self.pending else {
                return Ok(());
            };
            let mut b = self.book.lock().unwrap();
            if id == 15 {
                b.revoke(ticket)
            } else {
                ensure!(
                    b.approve(
                        ticket,
                        if id == 14 { Role::Control } else { Role::View },
                        Instant::now()
                    ),
                    "Request expired or role unavailable."
                );
            }
            self.pending = None;
            return Ok(());
        }
        if id == 8 {
            let i = reading(w).ok_or_else(|| anyhow::anyhow!("Select a ticket first."))?;
            let mut b = self.book.lock().unwrap();
            if let Some(t) = b.rows.get(i) {
                let key = t.id;
                if self.shown == Some(key) {
                    set(w, 5, "");
                    self.shown = None
                }
                if self.active.is_none() {
                    b.rows.remove(i);
                } else {
                    b.revoke(key);
                }
            }
            return Ok(());
        }
        if self.active.is_some() {
            return Ok(());
        }
        match id {
            6 => {
                let role = if SendDlgItemMessageW(w, 9, BM_GETCHECK, 0, 0) == 1 {
                    Role::Control
                } else {
                    Role::View
                };
                let rule = Rule::parse(get(w, 3).trim(), get(w, 4).trim(), role)?;
                let mut b = self.book.lock().unwrap();
                let login = format!(r"GPDT\{}", rule.name);
                let secret = b.issue(rule, Instant::now())?;
                self.shown = b.rows.last().map(|t| t.id);
                let words = zeroize::Zeroizing::new(wide(secret.expose_secret()));
                SetWindowTextW(GetDlgItem(w, 5), words.as_ptr());
                set(w, 3, "");
                set(w, 4, "");
                SendDlgItemMessageW(w, 9, BM_SETCHECK, 0, 0);
                self.message =
                    format!("Sign in as {login}   /   Share the password privately before Start.");
            }
            10 => {
                let ip = get(w, 1).trim().parse::<Ipv4Addr>()?;
                let port = get(w, 2).trim().parse::<u16>()?;
                ensure!(
                    ip.is_private() && port >= 1024,
                    "Enter a private LAN IP and port 1024–65535."
                );
                let book = self.book.clone();
                {
                    let mut b = book.lock().unwrap();
                    b.expire(Instant::now());
                    ensure!(
                        b.rows.iter().any(|t| t.phase == Phase::Issued),
                        "Issue a fresh guest ticket first."
                    );
                }
                self.shown = None;
                set(w, 5, "");
                set(w, 3, "");
                set(w, 4, "");
                let (stop, cancel) = oneshot::channel();
                let (tx, events) = channel();
                let heartbeat = std::sync::Arc::new(std::sync::Mutex::new(Instant::now()));
                let beat = heartbeat.clone();
                let thread = thread::Builder::new().stack_size(8*1024*1024).spawn(move || {
                    let runtime=tokio::runtime::Builder::new_current_thread().enable_all().build();
                    let result=runtime.map_err(anyhow::Error::from).and_then(|rt| {
                        rt.block_on(async {
                            let unsafe_state = async {
                                while desktop::safe_desktop() && beat.lock().unwrap().elapsed() < Duration::from_secs(3) {
                                    tokio::time::sleep(Duration::from_millis(100)).await;
                                }
                            };
                            tokio::select! {
                                biased;
                                _ = cancel => Ok(()),
                                _ = unsafe_state => anyhow::bail!("Desktop or panel unavailable"),
                                result = host(ip, port, book, tx.clone()) => result,
                            }
                        })
                    });
                    if let Err(e)=result { let _ = tx.send(format!("!{e}")); }
                })?;
                self.active = Some(Run {
                    stop,
                    events,
                    thread,
                    heartbeat,
                });
                for i in [1, 2, 3, 4, 6, 9] {
                    enabled(w, i, false)
                }
                set(w, 10, "Stop all");
                self.message = "Starting…".into();
            }
            _ => {}
        }
        Ok(())
    }
    unsafe fn poll(&mut self, w: HWND) {
        if let Some(run) = &self.active {
            *run.heartbeat.lock().unwrap() = Instant::now();
            let finished = run.thread.is_finished();
            let mut error = None;
            for event in run.events.try_iter() {
                if let Some(fp) = event.strip_prefix('#') {
                    set(w, 12, fp)
                } else if let Some(e) = event.strip_prefix('!') {
                    error = Some(e.to_owned())
                } else {
                    self.message = event
                }
            }
            if error.is_some() || finished {
                self.stop(w);
                self.message = format!("Stopped   /   {}", error.unwrap_or("Host exited".into()));
            }
        }
        let mut b = self.book.lock().unwrap();
        let now = Instant::now();
        b.expire(now);
        if self.shown.is_some_and(|key| {
            !b.rows
                .iter()
                .any(|t| t.id == key && t.phase == Phase::Issued)
        }) {
            self.shown = None;
            set(w, 5, "");
        }
        let mut status = self.message.clone();
        let mut control = false;
        let previous = self.pending.take();
        let selected = reading(w);
        let top = SendDlgItemMessageW(w, 7, LB_GETTOPINDEX, 0, 0);
        let list = GetDlgItem(w, 7);
        let mut rows = Vec::new();
        for t in &b.rows {
            let name = &t.rule.name;
            let remaining = t.remaining(now);
            let state = match t.phase {
                Phase::Issued => format!("Ready   {remaining}s"),
                Phase::Pending(peer) => {
                    self.pending = Some(t.id);
                    control = t.rule.role == Role::Control;
                    status = format!(
                        "Approve {name} from {peer}?   Up to {:?}   •   {remaining}s",
                        t.rule.role
                    );
                    "Awaiting approval".into()
                }
                Phase::Active(peer, role) => {
                    status = format!(
                        "Sharing with {name}   •   {peer}   •   {role:?}   •   {remaining}s left"
                    );
                    format!("Active   {role:?}")
                }
                Phase::Closed => "Closed".into(),
            };
            rows.push(format!(
                r"  GPDT\{name}   /   {}   /   {:?}   /   {state}",
                t.rule.net, t.rule.role
            ));
        }
        drop(b);
        if rows != self.last_rows {
            SendMessageW(list, WM_SETREDRAW, 0, 0);
            SendMessageW(list, LB_RESETCONTENT, 0, 0);
            for row in &rows {
                SendMessageW(list, LB_ADDSTRING, 0, wide(row).as_ptr() as _);
            }
            if let Some(i) = selected {
                SendMessageW(list, LB_SETCURSEL, i, 0);
            }
            SendMessageW(list, LB_SETTOPINDEX, top as _, 0);
            SendMessageW(list, WM_SETREDRAW, 1, 0);
            InvalidateRect(list, null_mut(), 1);
            self.last_rows = rows;
        }
        if self.pending.is_some() && previous != self.pending {
            if IsIconic(w) != 0 {
                ShowWindow(w, SW_SHOWNOACTIVATE);
            }
            FlashWindowEx(&FLASHWINFO {
                cbSize: std::mem::size_of::<FLASHWINFO>() as _,
                hwnd: w,
                dwFlags: FLASHW_TRAY,
                uCount: 5,
                dwTimeout: 0,
            });
        }
        enabled(w, 13, self.pending.is_some());
        enabled(w, 14, control);
        enabled(w, 15, self.pending.is_some());
        if get(w, 11) != status {
            set(w, 11, &status);
        }
    }
}
unsafe extern "system" fn proc(w: HWND, m: u32, a: WPARAM, b: LPARAM) -> LRESULT {
    match m {
        WM_COMMAND if a >> 16 == 0 && matches!(a, 6 | 8 | 10 | 13..=15) => {
            STATE.with(|s| {
                if let Ok(mut app) = s.try_borrow_mut() {
                    if let Err(e) = app.command(w, a as _) {
                        app.message = e.to_string();
                    }
                    app.poll(w);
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
        WM_POWERBROADCAST if a as u32 == PBT_APMSUSPEND => {
            STATE.with(|s| {
                if let Ok(mut app) = s.try_borrow_mut() {
                    app.stop(w)
                }
            });
            1
        }
        WM_WTSSESSION_CHANGE
            if matches!(
                a as u32,
                WTS_SESSION_LOCK
                    | WTS_SESSION_LOGOFF
                    | WTS_CONSOLE_DISCONNECT
                    | WTS_REMOTE_DISCONNECT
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
            bottom: scale(610),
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
                WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL as u32,
                regular,
            )
        };
        item(20, "STATIC", "Remote desktop", 26, 13, 350, 40, 0, title);
        item(
            10,
            "BUTTON",
            "Start hosting",
            464,
            12,
            170,
            40,
            WS_TABSTOP,
            bold,
        );
        item(11, "STATIC", "", 27, 59, 608, 40, 0, bold);
        label("This PC’s LAN IP", 27, 102, 178);
        label("Port", 215, 102, 70);
        edit(1, &local_ip(), 27, 125, 174);
        edit(2, "3390", 215, 125, 73);
        item(
            9,
            "BUTTON",
            " Permit Control for the next guest",
            310,
            121,
            320,
            33,
            WS_TABSTOP | BS_AUTOCHECKBOX as u32,
            regular,
        );
        label("Guest name", 27, 166, 163);
        label("Client IP or CIDR (guest PC)", 206, 166, 208);
        edit(3, "", 27, 189, 165);
        edit(4, "", 206, 189, 223);
        item(
            6,
            "BUTTON",
            "Issue 5-minute ticket",
            443,
            187,
            191,
            32,
            WS_TABSTOP,
            bold,
        );
        label("Latest password", 27, 238, 140);
        item(
            5,
            "EDIT",
            "",
            176,
            234,
            458,
            27,
            WS_BORDER | WS_TABSTOP | ES_READONLY as u32,
            regular,
        );
        item(
            7,
            "LISTBOX",
            "",
            27,
            276,
            607,
            99,
            WS_BORDER | WS_TABSTOP | WS_VSCROLL | LBS_NOINTEGRALHEIGHT as u32,
            regular,
        );
        for (id, text, x, width) in [
            (13, "Allow View", 27, 132),
            (14, "Allow Control", 169, 145),
            (15, "Deny", 324, 107),
            (8, "Revoke selected", 449, 185),
        ] {
            item(id, "BUTTON", text, x, 390, width, 36, WS_TABSTOP, bold);
        }
        item(
            22,
            "STATIC",
            if std::env::args_os().len() > 1 {
                "Managed certificate   /   SHA-256"
            } else {
                "Lab only   /   Self-signed certificate   /   SHA-256"
            },
            27,
            448,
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
            473,
            607,
            25,
            WS_BORDER | WS_TABSTOP | ES_READONLY as u32 | ES_AUTOHSCROLL as u32,
            small,
        );
        item(23,"STATIC","View shares your primary screen. Control lets a guest use your signed-in account, including running apps. Stop all clears every ticket.",27,516,603,55,0,regular);
        STATE.with(|s| {
            let mut app = s.borrow_mut();
            app.message = "Offline   /   Issue a ticket before hosting".into();
            app.poll(w)
        });
        if WTSRegisterSessionNotification(w, 0) == 0 {
            MessageBoxW(w,wide("Cannot monitor session locks. Please try again after Windows finishes starting.").as_ptr(),wide("GPDT RDP").as_ptr(),MB_ICONERROR);
            return;
        }
        if SetTimer(w, 1, 250, None) == 0 {
            DestroyWindow(w);
            return;
        }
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
