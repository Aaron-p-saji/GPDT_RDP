use super::*;
use std::{collections::HashSet, mem::size_of, ptr::null_mut};
use windows_sys::Win32::{
    Graphics::Gdi::*,
    UI::{Input::KeyboardAndMouse::*, WindowsAndMessaging::*},
};

pub struct Screen {
    size: DesktopSize,
    tx: Sender<String>,
    source: Ipv4Addr,
}
fn dimensions() -> (i32, i32) {
    unsafe { (GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN)) }
}
impl Screen {
    pub fn new(tx: Sender<String>, source: Ipv4Addr) -> Result<Self> {
        let (w, h) = dimensions();
        ensure!(
            (320..=4096).contains(&w) && (200..=4096).contains(&h),
            "Unsupported primary screen size."
        );
        Ok(Self {
            size: DesktopSize {
                width: w as _,
                height: h as _,
            },
            tx,
            source,
        })
    }
}
#[async_trait::async_trait]
impl RdpServerDisplay for Screen {
    async fn size(&mut self) -> DesktopSize {
        self.size
    }
    async fn updates(
        &mut self,
        _: DisplayContext,
    ) -> ServerResult<Box<dyn RdpServerDisplayUpdates>> {
        let _ = self
            .tx
            .send(format!("Sharing primary screen with {}", self.source));
        Ok(Box::new(Frames {
            size: self.size,
            tick: tokio::time::interval(Duration::from_millis(125)),
            last: vec![],
            refresh: 0,
        }))
    }
}
struct Frames {
    size: DesktopSize,
    tick: tokio::time::Interval,
    last: Vec<u8>,
    refresh: u8,
}
fn capture(w: i32, h: i32) -> Option<Vec<u8>> {
    if dimensions() != (w, h) {
        return None;
    }
    // All GDI handles stay on this thread and are released before yielding.
    unsafe {
        let dc = GetDC(null_mut());
        if dc.is_null() {
            return None;
        }
        let mem = CreateCompatibleDC(dc);
        let bmp = CreateCompatibleBitmap(dc, w, h);
        let mut pixels = vec![0; (w * h * 4) as usize];
        let mut success = false;
        if !mem.is_null() && !bmp.is_null() {
            let old = SelectObject(mem, bmp);
            let copied = BitBlt(mem, 0, 0, w, h, dc, 0, 0, SRCCOPY | CAPTUREBLT);
            SelectObject(mem, old);
            let mut info = BITMAPINFO::default();
            info.bmiHeader = BITMAPINFOHEADER {
                biSize: size_of::<BITMAPINFOHEADER>() as _,
                biWidth: w,
                biHeight: -h,
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB,
                ..Default::default()
            };
            success = copied != 0
                && GetDIBits(
                    mem,
                    bmp,
                    0,
                    h as _,
                    pixels.as_mut_ptr().cast(),
                    &mut info,
                    DIB_RGB_COLORS,
                ) == h;
        }
        if !bmp.is_null() {
            DeleteObject(bmp);
        }
        if !mem.is_null() {
            DeleteDC(mem);
        }
        ReleaseDC(null_mut(), dc);
        success.then_some(pixels)
    }
}
#[async_trait::async_trait]
impl RdpServerDisplayUpdates for Frames {
    async fn next_update(&mut self) -> ServerResult<Option<DisplayUpdate>> {
        let DesktopSize { width, height } = self.size;
        self.tick
            .set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            self.tick.tick().await;
            let pixels = capture(width.into(), height.into()).ok_or_else(|| {
                ServerError::reason("screen", "Capture failed or resolution changed")
            })?;
            self.refresh = (self.refresh + 1) % 24;
            if self.refresh != 0 && self.last == pixels {
                continue;
            }
            self.last.clone_from(&pixels);
            return Ok(Some(DisplayUpdate::Bitmap(BitmapUpdate {
                x: 0,
                y: 0,
                width: width.try_into().unwrap(),
                height: height.try_into().unwrap(),
                stride: (width as usize * 4).try_into().unwrap(),
                format: PixelFormat::BgrX32,
                data: pixels.into(),
            })));
        }
    }
}
pub struct Input {
    enabled: bool,
    held: HashSet<(u16, u32)>,
    buttons: HashSet<u32>,
}
impl Input {
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled,
            held: HashSet::new(),
            buttons: HashSet::new(),
        }
    }
    fn send(event: INPUT) {
        unsafe {
            SendInput(1, &event, size_of::<INPUT>() as _);
        }
    }
    fn key(code: u16, flags: u32) {
        Self::send(INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wScan: code,
                    dwFlags: flags,
                    ..Default::default()
                },
            },
        })
    }
    fn pointer(flags: u32, data: i32) {
        Self::send(INPUT {
            r#type: INPUT_MOUSE,
            Anonymous: INPUT_0 {
                mi: MOUSEINPUT {
                    dwFlags: flags,
                    mouseData: data as _,
                    ..Default::default()
                },
            },
        })
    }
    fn position(x: u16, y: u16) {
        let (w, h) = dimensions();
        unsafe {
            SetCursorPos((x as i32).min(w - 1), (y as i32).min(h - 1));
        }
    }
}
impl Drop for Input {
    fn drop(&mut self) {
        for &(k, f) in &self.held {
            Self::key(k, f | KEYEVENTF_KEYUP)
        }
        for &up in &self.buttons {
            Self::pointer(up, 0)
        }
    }
}
impl RdpServerInputHandler for Input {
    fn keyboard(&mut self, e: KeyboardEvent) {
        if !self.enabled {
            return;
        }
        use KeyboardEvent::*;
        let up = matches!(e, Released { .. } | UnicodeReleased(_));
        let (code, flags) = match e {
            Pressed { code, extended, .. } | Released { code, extended, .. } => (
                code as u16,
                KEYEVENTF_SCANCODE | if extended { KEYEVENTF_EXTENDEDKEY } else { 0 },
            ),
            UnicodePressed(c) | UnicodeReleased(c) => (c, KEYEVENTF_UNICODE),
            _ => return,
        };
        if up {
            self.held.remove(&(code, flags));
        } else {
            self.held.insert((code, flags));
        }
        Self::key(code, flags | if up { KEYEVENTF_KEYUP } else { 0 })
    }
    fn mouse(&mut self, e: MouseEvent) {
        if !self.enabled {
            return;
        }
        match e {
            MouseEvent::Move { x, y } => Self::position(x, y),
            MouseEvent::Button {
                x,
                y,
                button,
                pressed,
            } => {
                let (down, up) = match button {
                    MouseButton::Left => (MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP),
                    MouseButton::Right => (MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP),
                    MouseButton::Middle => (MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP),
                    _ => return,
                };
                Self::position(x, y);
                if pressed {
                    self.buttons.insert(up);
                } else {
                    self.buttons.remove(&up);
                }
                Self::pointer(if pressed { down } else { up }, 0)
            }
            MouseEvent::VerticalScroll { value } => Self::pointer(MOUSEEVENTF_WHEEL, value.into()),
            _ => {}
        }
    }
}
