//! 把一条反代流量的请求与响应落盘，供事后做接口分析。
//!
//! 一次请求一个目录：`<record_dir>/<时间>-<序号>-<host>/`
//! 里面是 request.txt（头 + 体）、response.txt（头 + 体）、meta.json。
//!
//! 刻意不做的事：
//! * 不阻塞代理——写盘失败只打一次警告，之后静默放弃这条记录；
//! * 不无限增长——响应最多存 record_max_bytes，超出部分记录被截断。

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::config::ProxyConfig;
use crate::log_warn;

static WARNED: AtomicBool = AtomicBool::new(false);
static SEQ: AtomicU64 = AtomicU64::new(0);

pub struct Recorder {
    dir: PathBuf,
    meta: Meta,
    max: usize,
    req_bytes: usize,
    resp_bytes: usize,
    freq: Option<File>,
    fresp: Option<File>,
    truncated_response: bool,
}

struct Meta {
    host: String,
    path: String,
    method: String,
    time: String,
}

impl Recorder {
    /// 按配置决定要不要录；不需要就返回 None。
    pub fn maybe(
        cfg: &ProxyConfig,
        host: &str,
        path: &str,
        method: &str,
        request_head: &[u8],
        request_body: &[u8],
    ) -> Option<Self> {
        let dir_root = cfg.record_dir.as_ref()?;
        if !cfg.record_hosts.is_empty()
            && !cfg
                .record_hosts
                .iter()
                .any(|h| host.to_ascii_lowercase().contains(&h.to_ascii_lowercase()))
        {
            return None;
        }

        let stamp =
            time::OffsetDateTime::now_local().unwrap_or_else(|_| time::OffsetDateTime::now_utc());
        let stamp_text = format!(
            "{:04}{:02}{:02}-{:02}{:02}{:02}-{:06}",
            stamp.year(),
            u8::from(stamp.month()),
            stamp.day(),
            stamp.hour(),
            stamp.minute(),
            stamp.second(),
            stamp.microsecond()
        );
        let safe_host: String = host
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                    c
                } else {
                    '_'
                }
            })
            .take(60)
            .collect();
        let safe_host = if safe_host.is_empty() {
            "host".to_string()
        } else {
            safe_host
        };
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = PathBuf::from(dir_root).join(format!("{stamp_text}-{seq:04}-{safe_host}"));

        if let Err(e) = std::fs::create_dir_all(&dir) {
            if !WARNED.swap(true, Ordering::Relaxed) {
                log_warn!("录制目录不可写（{}）：{e}，本次起不再录制", dir.display());
            }
            return None;
        }

        let mut rec = Self {
            dir,
            meta: Meta {
                host: host.to_string(),
                path: path.to_string(),
                method: method.to_string(),
                time: format!(
                    "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}",
                    stamp.year(),
                    u8::from(stamp.month()),
                    stamp.day(),
                    stamp.hour(),
                    stamp.minute(),
                    stamp.second(),
                    stamp.millisecond()
                ),
            },
            max: cfg.record_max_bytes,
            req_bytes: 0,
            resp_bytes: 0,
            freq: None,
            fresp: None,
            truncated_response: false,
        };
        rec.write_request(request_head, request_body);
        Some(rec)
    }

    fn write_request(&mut self, head: &[u8], body: &[u8]) {
        let path = self.dir.join("request.txt");
        match OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&path)
        {
            Ok(mut f) => {
                let _ = f.write_all(head);
                let _ = f.write_all(body);
                let _ = f.flush();
                self.req_bytes = body.len();
                self.freq = Some(f);
            }
            Err(e) => log_warn!("录制请求失败（{}）：{e}", self.dir.display()),
        }
    }

    pub fn write_response_head(&mut self, head: &[u8]) {
        if self.fresp.is_some() {
            return;
        }
        let path = self.dir.join("response.txt");
        match OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&path)
        {
            Ok(mut f) => {
                if let Err(e) = f.write_all(head) {
                    log_warn!("录制响应失败（{}）：{e}", self.dir.display());
                    return;
                }
                let _ = f.flush();
                self.fresp = Some(f);
            }
            Err(e) => log_warn!("录制响应失败（{}）：{e}", self.dir.display()),
        }
    }

    /// 响应体逐块落盘；超过上限后不再写，但继续计数。
    pub fn write_body(&mut self, piece: &[u8]) {
        let before = self.resp_bytes;
        self.resp_bytes += piece.len();
        let Some(f) = self.fresp.as_mut() else {
            return;
        };
        let room = self.max.saturating_sub(before + 1);
        if room == 0 {
            self.truncated_response = true;
            return;
        }
        let data = if piece.len() > room {
            self.truncated_response = true;
            &piece[..room]
        } else {
            piece
        };
        if let Err(e) = f.write_all(data) {
            log_warn!("录制响应体失败（{}）：{e}", self.dir.display());
            self.fresp = None;
        } else {
            let _ = f.flush();
        }
    }

    pub fn close(mut self, body_bytes: usize) {
        self.freq = None;
        self.fresp = None;
        let meta = format!(
            "{{\n  \"host\": {},\n  \"path\": {},\n  \"method\": {},\n  \"time\": {},\n  \
             \"request_body_bytes\": {},\n  \"response_body_bytes\": {},\n  \
             \"max_record_bytes\": {},\n  \"truncated\": {{\"request\": false, \"response\": {}}}\n}}\n",
            json_str(&self.meta.host),
            json_str(&self.meta.path),
            json_str(&self.meta.method),
            json_str(&self.meta.time),
            self.req_bytes,
            body_bytes,
            self.max,
            self.truncated_response
        );
        if let Err(e) = std::fs::write(self.dir.join("meta.json"), meta) {
            log_warn!("写录制元数据失败（{}）：{e}", self.dir.display());
        }
    }
}

fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 测试用的临时目录。放 target/ 下而不是系统临时目录：
    /// 受限环境下系统临时目录可能不可写，那会让这条测试假失败。
    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("test-scratch")
            .join(format!("{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn records_when_enabled() {
        let dir = scratch("rec");
        let mut cfg = ProxyConfig::default();
        cfg.record_dir = Some(dir.display().to_string());
        cfg.record_max_bytes = 4;

        let mut rec = Recorder::maybe(
            &cfg,
            "a.test",
            "/p",
            "POST",
            b"POST /p HTTP/1.1\r\n\r\n",
            b"hello",
        )
        .expect("应开启录制");
        rec.write_response_head(b"HTTP/1.1 200 OK\r\n\r\n");
        rec.write_body(b"0123456789");
        let dir_path = rec.dir.clone();
        rec.close(10);

        let req = std::fs::read_to_string(dir_path.join("request.txt")).unwrap();
        assert!(req.contains("POST /p"));
        assert!(req.ends_with("hello"));
        let resp = std::fs::read_to_string(dir_path.join("response.txt")).unwrap();
        assert!(resp.contains("200 OK"));
        let meta = std::fs::read_to_string(dir_path.join("meta.json")).unwrap();
        assert!(meta.contains("\"truncated\": {\"request\": false, \"response\": true}"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn no_dir_means_no_recording() {
        let cfg = ProxyConfig::default();
        assert!(Recorder::maybe(&cfg, "a", "/", "GET", b"", b"").is_none());
    }

    #[test]
    fn host_filter_skips() {
        let mut cfg = ProxyConfig::default();
        cfg.record_dir = Some(std::env::temp_dir().display().to_string());
        cfg.record_hosts = vec!["wanted".into()];
        assert!(Recorder::maybe(&cfg, "other.test", "/", "GET", b"", b"").is_none());
    }

    #[test]
    fn json_escapes() {
        assert_eq!(json_str("a\"b"), "\"a\\\"b\"");
        assert_eq!(json_str("a\nb"), "\"a\\nb\"");
    }
}
