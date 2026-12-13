//! HTTP/1.1 的字节层处理：头解析、分块编解码、头改写、CORS、本地应答。
//!
//! 这里刻意不引入 HTTP 库：这个代理要**原样保留**源站的响应头与状态码，
//! 还要在流式转发时精确控制 Content-Length / chunked 的取舍，
//! 通用 HTTP 库的抽象层反而挡路。

use crate::config::ProxyConfig;

pub const MAX_HTTP_HEAD: usize = 32 * 1024;
pub const MAX_BODY: usize = 8 * 1024 * 1024;
pub const MAX_STREAM_BODY: usize = 64 * 1024 * 1024;
pub const MAX_REQUEST_BODY: usize = 8 * 1024 * 1024;

const HOP_BY_HOP: &[&str] = &[
    "connection",
    "proxy-connection",
    "keep-alive",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "proxy-authorization",
    "proxy-authenticate",
];

const CORS_HEADERS: &[&str] = &[
    "access-control-allow-origin",
    "access-control-allow-methods",
    "access-control-allow-headers",
    "access-control-allow-credentials",
    "access-control-expose-headers",
    "access-control-max-age",
];

/// 从 HTTP 请求头里取 (方法, 请求目标)；取不到就按 GET / 处理。
pub fn parse_request_head(data: &[u8]) -> (String, String) {
    let head = match find_sub(data, b"\r\n\r\n") {
        Some(i) => &data[..i],
        None => data,
    };
    let first = match find_sub(head, b"\r\n") {
        Some(i) => &head[..i],
        None => head,
    };
    let line = String::from_utf8_lossy(first);
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let target = parts.next().unwrap_or("/");
    if !method.chars().all(|c| c.is_ascii_uppercase()) {
        return ("GET".into(), "/".into());
    }
    (method.to_string(), target.to_string())
}

pub fn find_sub(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

/// 从请求/响应头里取某个字段的值；取不到返回空串。
pub fn header(head: &[u8], name: &str) -> String {
    let want = name.trim().to_ascii_lowercase();
    for raw in head.split(|b| *b == b'\n') {
        let raw = raw.strip_suffix(b"\r").unwrap_or(raw);
        if raw.is_empty() {
            continue;
        }
        let Some(colon) = raw.iter().position(|b| *b == b':') else {
            continue;
        };
        let key = String::from_utf8_lossy(&raw[..colon])
            .trim()
            .to_ascii_lowercase();
        if key == want {
            let v = String::from_utf8_lossy(&raw[colon + 1..]);
            return v.trim().to_string();
        }
    }
    String::new()
}

/// 统计同名头出现了几次（HTTP 允许重复，但 `Host` 只应有一个）。
pub fn header_count(head: &[u8], name: &str) -> usize {
    let want = name.trim().to_ascii_lowercase();
    let mut n = 0;
    for raw in head.split(|b| *b == b'\n') {
        let raw = raw.strip_suffix(b"\r").unwrap_or(raw);
        if raw.is_empty() {
            continue;
        }
        let Some(colon) = raw.iter().position(|b| *b == b':') else {
            continue;
        };
        let key = String::from_utf8_lossy(&raw[..colon])
            .trim()
            .to_ascii_lowercase();
        // 只数请求头，跳过请求行（请求行没有冒号，上面的 position 已经过滤掉）
        if key == want {
            n += 1;
        }
    }
    n
}

/// 逐跳字段集合判定。
pub fn is_hop_by_hop(name: &str) -> bool {
    HOP_BY_HOP.contains(&name)
}

/// 状态行是否允许有正文。204/304 和 1xx 没有正文，按整包读完会白等 EOF。
pub fn status_allows_body(status: &str) -> bool {
    let code: u16 = status
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(200);
    !(code == 204 || code == 304 || (100..200).contains(&code))
}

/// 源站声明的正文长度；分块或未知时返回 None。
pub fn body_length(head: &[u8]) -> Option<usize> {
    if header(head, "transfer-encoding")
        .to_ascii_lowercase()
        .contains("chunked")
    {
        return None;
    }
    header(head, "content-length").trim().parse().ok()
}

/// 解开 Transfer-Encoding: chunked 的正文。
///
/// 不处理这一层就会出事：源站回的是 `1a2b\r\n<gzip>\r\n0\r\n\r\n`，
/// 而改写响应头时会把 transfer-encoding 换成 Content-Length，
/// 分块的长度行就混进了压缩正文里，浏览器解压直接失败。
///
/// 做的是宽松解析：遇到不完整的分块就停下、把已解出的部分返回，
/// 绝不因为尾部少几个字节就把整条响应判死。
pub fn dechunk(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        let Some(eol_rel) = find_sub(&data[pos..], b"\r\n") else {
            // 连长度行都没有：压根没分块（或截断在长度行里）
            if out.is_empty() {
                out.extend_from_slice(&data[pos..]);
            }
            return out;
        };
        let eol = pos + eol_rel;
        let line = &data[pos..eol];
        let line = match find_sub(line, b";") {
            Some(i) => &line[..i],
            None => line,
        };
        let line = String::from_utf8_lossy(line);
        let line = line.trim();
        if line.is_empty() {
            pos = eol + 2;
            continue;
        }
        let Ok(size) = usize::from_str_radix(line, 16) else {
            // 不是合法的分块头：把剩下的当作原始正文，止血优先
            if out.is_empty() {
                out.extend_from_slice(&data[pos..]);
            }
            return out;
        };
        if size == 0 {
            break;
        }
        let start = eol + 2;
        let end = start + size;
        if end > data.len() {
            out.extend_from_slice(&data[start..]);
            break;
        }
        out.extend_from_slice(&data[start..end]);
        pos = end;
        if data[pos..].starts_with(b"\r\n") {
            pos += 2;
        }
    }
    out
}

/// 边读边解分块，用于不预读整包的场景。
#[derive(Default)]
pub struct ChunkedReader {
    buf: Vec<u8>,
    state: ChunkState,
    need: usize,
    pub done: bool,
    pub trailer_seen: bool,
}

#[derive(Default, PartialEq, Eq, Clone, Copy)]
enum ChunkState {
    #[default]
    Size,
    Data,
    Crlf,
    Trailer,
}

impl ChunkedReader {
    pub fn new() -> Self {
        Self::default()
    }

    /// 喂入原始分块流，返回这次能解出的正文。
    pub fn feed(&mut self, chunk: &[u8]) -> Vec<u8> {
        self.buf.extend_from_slice(chunk);
        let mut out = Vec::new();
        while !self.done {
            match self.state {
                ChunkState::Size => {
                    let Some(eol) = find_sub(&self.buf, b"\r\n") else {
                        if self.buf.len() > 1024 {
                            // 长度行异常长，放弃解析
                            out.extend_from_slice(&self.buf);
                            self.buf.clear();
                            self.done = true;
                        }
                        break;
                    };
                    let line = self.buf[..eol].to_vec();
                    self.buf.drain(..eol + 2);
                    let line = match find_sub(&line, b";") {
                        Some(i) => line[..i].to_vec(),
                        None => line,
                    };
                    let line = String::from_utf8_lossy(&line).trim().to_string();
                    if line.is_empty() {
                        continue;
                    }
                    let Ok(n) = usize::from_str_radix(&line, 16) else {
                        // 头写错了（其实没分块）：剩下的原样吐出去，别再吞
                        out.extend_from_slice(&self.buf);
                        self.buf.clear();
                        self.done = true;
                        break;
                    };
                    self.need = n;
                    self.state = if n == 0 {
                        ChunkState::Trailer
                    } else {
                        ChunkState::Data
                    };
                }
                ChunkState::Data => {
                    let take = self.need.min(self.buf.len());
                    if take > 0 {
                        out.extend_from_slice(&self.buf[..take]);
                        self.buf.drain(..take);
                        self.need -= take;
                    }
                    if self.need == 0 {
                        self.state = ChunkState::Crlf;
                    } else {
                        break;
                    }
                }
                ChunkState::Crlf => {
                    if self.buf.len() < 2 {
                        break;
                    }
                    self.buf.drain(..2); // 丢掉块尾的 \r\n
                    self.state = ChunkState::Size;
                }
                ChunkState::Trailer => {
                    // 0 块之后可能还有 trailer，遇到空行才算完
                    let Some(eol) = find_sub(&self.buf, b"\r\n") else {
                        break;
                    };
                    let empty = eol == 0;
                    self.buf.drain(..eol + 2);
                    if empty {
                        self.trailer_seen = true;
                        self.done = true;
                    }
                }
            }
        }
        out
    }
}

/// 把一段正文包成一个 HTTP 分块。空数据不发。
pub fn chunk_frame(data: &[u8]) -> Vec<u8> {
    if data.is_empty() {
        return Vec::new();
    }
    let mut out = format!("{:x}\r\n", data.len()).into_bytes();
    out.extend_from_slice(data);
    out.extend_from_slice(b"\r\n");
    out
}

/// 分块流的结束标记。
pub fn chunk_end() -> &'static [u8] {
    b"0\r\n\r\n"
}

/// 用客户端原始请求头拼一条发往源站的请求：剔除逐跳字段，Host 换成源站。
///
/// body 必须原样带上：只转头不转体的话，Content-Length 还在、正文没了，
/// 源站会一直等那 N 字节，表现为「源站超时」——POST/PUT 必踩。
///
/// client_ip 非空时补上 X-Real-IP 与 X-Forwarded-For。客户端自己带的
/// X-Forwarded-For 会保留并追加，不覆盖。
pub fn build_origin_request(
    method: &str,
    path: &str,
    host_header: &str,
    head: &[u8],
    body: &[u8],
    client_ip: &str,
) -> Vec<u8> {
    let mut kept: Vec<Vec<u8>> = Vec::new();
    let mut prior_xff = String::new();

    for raw in head.split(|b| *b == b'\n') {
        let raw = raw.strip_suffix(b"\r").unwrap_or(raw);
        if raw.is_empty() {
            continue;
        }
        let Some(colon) = raw.iter().position(|b| *b == b':') else {
            continue;
        };
        let name = String::from_utf8_lossy(&raw[..colon])
            .trim()
            .to_ascii_lowercase();
        if name.is_empty() || is_hop_by_hop(&name) || name == "host" {
            continue;
        }
        if name == "x-forwarded-for" {
            prior_xff = String::from_utf8_lossy(&raw[colon + 1..])
                .trim()
                .to_string();
            continue;
        }
        if !client_ip.is_empty() && name == "x-real-ip" {
            continue;
        }
        if name == "content-length" {
            // 长度按实际 body 重算：客户端可能用分块、也可能被我们截断过
            continue;
        }
        kept.push(raw.to_vec());
    }

    let mut lines: Vec<Vec<u8>> = Vec::with_capacity(kept.len() + 6);
    lines.push(format!("{method} {path} HTTP/1.1").into_bytes());
    lines.push(format!("Host: {host_header}").into_bytes());
    lines.extend(kept);
    if !client_ip.is_empty() {
        let chain = if prior_xff.is_empty() {
            client_ip.to_string()
        } else {
            format!("{prior_xff}, {client_ip}")
        };
        lines.push(format!("X-Forwarded-For: {chain}").into_bytes());
        lines.push(format!("X-Real-IP: {client_ip}").into_bytes());
    } else if !prior_xff.is_empty() {
        lines.push(format!("X-Forwarded-For: {prior_xff}").into_bytes());
    }
    if !body.is_empty() {
        lines.push(format!("Content-Length: {}", body.len()).into_bytes());
    }
    lines.push(b"Connection: close".to_vec());

    let mut out = lines.join(&b"\r\n"[..]);
    out.extend_from_slice(b"\r\n\r\n");
    out.extend_from_slice(body);
    out
}

/// 算出要补的 CORS 响应头。
///
/// 默认回显请求里的 Origin 并放行凭据；配置成 "*" 时用通配
/// （此时不能带 Allow-Credentials，浏览器会直接拒收）。
pub fn cors_headers(request_head: &[u8], cfg: &ProxyConfig) -> Vec<String> {
    if !cfg.cors {
        return Vec::new();
    }
    let origin = cfg
        .cors_origin
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .unwrap_or_else(|| header(request_head, "origin"));
    if origin.is_empty() {
        return Vec::new();
    }
    let allow_credentials = origin != "*";
    let mut headers = vec![
        format!("Access-Control-Allow-Origin: {origin}"),
        "Access-Control-Allow-Methods: GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS".to_string(),
    ];
    let req_headers = header(request_head, "access-control-request-headers");
    headers.push(format!(
        "Access-Control-Allow-Headers: {}",
        if req_headers.is_empty() {
            "*, Authorization, Content-Type, X-Requested-With"
        } else {
            &req_headers
        }
    ));
    if allow_credentials {
        headers.push("Access-Control-Allow-Credentials: true".into());
    }
    headers.push("Vary: Origin".into());
    headers
}

/// OPTIONS 预检本地直接应答，不打扰源站。
///
/// 不是预检（没带 Access-Control-Request-Method）时返回 None，交给源站处理。
pub fn preflight_response(request_head: &[u8], cfg: &ProxyConfig) -> Option<Vec<u8>> {
    if !cfg.cors {
        return None;
    }
    if header(request_head, "access-control-request-method").is_empty() {
        return None;
    }
    let mut lines = vec!["HTTP/1.1 204 No Content".to_string()];
    lines.extend(cors_headers(request_head, cfg));
    lines.push("Access-Control-Max-Age: 600".into());
    lines.push("Content-Length: 0".into());
    lines.push("Cache-Control: no-store".into());
    lines.push("Connection: close".into());
    lines.push(String::new());
    lines.push(String::new());
    Some(lines.join("\r\n").into_bytes())
}

pub fn error_response(code: u16, reason: &str, extra_headers: &[String]) -> Vec<u8> {
    let body = format!(
        "<!doctype html><meta charset=\"utf-8\"><title>{code}</title><h1>{code} {reason}</h1>"
    )
    .into_bytes();
    let mut head = format!(
        "HTTP/1.1 {code} {reason}\r\n\
         Content-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n",
        body.len()
    );
    for h in extra_headers {
        head.push_str(h);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    let mut out = head.into_bytes();
    out.extend_from_slice(&body);
    out
}

/// 回一个跳转。正文留空，只给 Location。
///
/// 用 302 不用 301：301 会被客户端永久缓存，之后改了规则也不生效。
pub fn redirect_response(location: &str, code: u16, extra_headers: &[String]) -> Vec<u8> {
    let mut head = format!(
        "HTTP/1.1 {code} Found\r\n\
         Location: {location}\r\n\
         Content-Length: 0\r\n\
         Cache-Control: no-store\r\n"
    );
    for h in extra_headers {
        head.push_str(h);
        head.push_str("\r\n");
    }
    head.push_str("Connection: close\r\n\r\n");
    head.into_bytes()
}

/// 回一段本地生成的正文（跳板页、SW 脚本用）。
///
/// 一律 Content-Length + Connection: close，不要 chunked：这两个响应都短，
/// 长度已知，给准确的长度客户端解析起来最省事。
pub fn bytes_response(
    code: u16,
    reason: &str,
    body: &[u8],
    content_type: &str,
    extra_headers: &[String],
) -> Vec<u8> {
    let mut head = format!(
        "HTTP/1.1 {code} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n",
        body.len()
    );
    for h in extra_headers {
        head.push_str(h);
        head.push_str("\r\n");
    }
    head.push_str("Connection: close\r\n\r\n");
    let mut out = head.into_bytes();
    out.extend_from_slice(body);
    out
}

/// 把源站响应头改成能直接回给客户端的样子。
///
/// 保留源站的状态码（404 不能变 200），只换掉长度与逐跳字段。
/// `extra_headers` 会被追加；若源站自己已经发过同名 CORS 头则先剔掉，
/// 避免出现两份 Allow-Origin 让浏览器判为非法。
///
/// `body` 为 None 表示**流式**。此时若源站给了 Content-Length 就原样转发，
/// 只有长度确实未知（分块 / 读到 EOF）才改成 chunked。这一点很要紧：
/// APK、安装包这类下载，客户端靠 Content-Length 算进度、判完整性，
/// 换成 chunked 会让它拿到 -1 或直接判响应非法。
pub fn rewrite_origin_head(
    head: &[u8],
    body: Option<&[u8]>,
    extra_headers: &[String],
    drop_cors: bool,
    close: bool,
) -> Vec<u8> {
    let mut replace: Vec<String> = extra_headers
        .iter()
        .map(|h| {
            h.split(':')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase()
        })
        .collect();
    if drop_cors {
        replace.extend(CORS_HEADERS.iter().map(|s| s.to_string()));
    }

    let mut lines = head
        .split(|b| *b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l));
    let status_line = lines.next().unwrap_or(b"");
    let status_text = String::from_utf8_lossy(status_line);
    let status_text = status_text.trim();
    // 源站常回 HTTP/1.0；回给客户端统一按 1.1 写
    let mut parts = status_text.splitn(3, ' ');
    let _version = parts.next();
    let rest: Vec<&str> = parts.collect();
    let status = if rest.is_empty() {
        "HTTP/1.1 200 OK".to_string()
    } else {
        format!("HTTP/1.1 {}", rest.join(" "))
    };

    let streaming = body.is_none();
    let no_body = !status_allows_body(&status);
    let known = if streaming && !no_body {
        body_length(head)
    } else {
        None
    };

    let mut out: Vec<Vec<u8>> = Vec::new();
    out.push(status.into_bytes());
    for raw in lines {
        if raw.is_empty() {
            continue;
        }
        let Some(colon) = raw.iter().position(|b| *b == b':') else {
            continue;
        };
        let name = String::from_utf8_lossy(&raw[..colon])
            .trim()
            .to_ascii_lowercase();
        if matches!(
            name.as_str(),
            "connection" | "keep-alive" | "transfer-encoding" | "cache-control" | "content-length"
        ) {
            continue;
        }
        if replace.iter().any(|r| r == &name) {
            continue;
        }
        out.push(raw.to_vec());
    }
    out.push(b"Cache-Control: no-store".to_vec());
    if no_body {
        out.push(b"Content-Length: 0".to_vec());
    } else if let Some(b) = body {
        out.push(format!("Content-Length: {}", b.len()).into_bytes());
    } else if let Some(n) = known {
        // 源站给了长度就照抄，客户端才能算进度
        out.push(format!("Content-Length: {n}").into_bytes());
    } else {
        // 长度未知，只能分块
        out.push(b"Transfer-Encoding: chunked".to_vec());
    }
    for h in extra_headers {
        out.push(h.as_bytes().to_vec());
    }
    // keep-alive：要求复用连接时不写 Connection: close
    out.push(if close {
        b"Connection: close".to_vec()
    } else {
        b"Connection: keep-alive".to_vec()
    });

    let mut res = out.join(&b"\r\n"[..]);
    res.extend_from_slice(b"\r\n\r\n");
    res
}

/// 从请求行 target 里取出路径部分（含 query）。
///
/// 代理风格请求行可能是绝对形式 `http://host/path?q`，这时只留 `/path?q`。
pub fn path_of(target: &str) -> String {
    if let Some(rest) = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))
    {
        return match rest.find('/') {
            Some(i) => rest[i..].to_string(),
            None => "/".into(),
        };
    }
    if target.starts_with('/') {
        target.to_string()
    } else {
        format!("/{target}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_request_line() {
        let head = b"POST /a?b=1 HTTP/1.1\r\nHost: x\r\n\r\n";
        assert_eq!(parse_request_head(head), ("POST".into(), "/a?b=1".into()));
    }

    #[test]
    fn garbage_request_line_falls_back() {
        let (m, t) = parse_request_head(b"\x00\x01\r\n\r\n");
        assert_eq!((m.as_str(), t.as_str()), ("GET", "/"));
    }

    #[test]
    fn header_lookup_is_case_insensitive() {
        let head = b"GET / HTTP/1.1\r\nContent-Length: 42\r\nX-A: v\r\n\r\n";
        assert_eq!(header(head, "content-length"), "42");
        assert_eq!(header(head, "X-A"), "v");
        assert_eq!(header(head, "missing"), "");
    }

    #[test]
    fn chunked_roundtrip() {
        let mut r = ChunkedReader::new();
        let mut out = r.feed(b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n");
        assert_eq!(out, b"hello world".to_vec());
        assert!(r.done);
        out.clear();
        assert_eq!(dechunk(b"5\r\nhello\r\n0\r\n\r\n"), b"hello".to_vec());
    }

    #[test]
    fn chunked_incremental() {
        let mut r = ChunkedReader::new();
        assert_eq!(r.feed(b"5\r\nhel"), b"hel".to_vec());
        assert_eq!(r.feed(b"lo\r\n0\r\n\r\n"), b"lo".to_vec());
        assert!(r.done);
    }

    #[test]
    fn chunked_tolerates_bad_tail() {
        // 尾部分块不完整：已解出的部分要保留
        assert_eq!(dechunk(b"3\r\nabc\r\nZZ"), b"abc".to_vec());
    }

    #[test]
    fn chunked_extension_ignored() {
        assert_eq!(dechunk(b"3;foo=bar\r\nabc\r\n0\r\n\r\n"), b"abc".to_vec());
    }

    #[test]
    fn status_body_rules() {
        assert!(!status_allows_body("HTTP/1.1 204 No Content"));
        assert!(!status_allows_body("HTTP/1.1 304 Not Modified"));
        assert!(!status_allows_body("HTTP/1.1 100 Continue"));
        assert!(status_allows_body("HTTP/1.1 200 OK"));
        assert!(status_allows_body("HTTP/1.1 404 Not Found"));
    }

    #[test]
    fn body_length_prefers_te() {
        let head = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert_eq!(body_length(head), None);
        let head = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n";
        assert_eq!(body_length(head), Some(10));
    }

    #[test]
    fn rewrite_keeps_status_and_drops_hop_headers() {
        let head = b"HTTP/1.0 404 Not Found\r\nContent-Length: 3\r\nConnection: keep-alive\r\nX-Keep: 1\r\n\r\n";
        let out = rewrite_origin_head(head, Some(b"abc"), &[], false, true);
        let text = String::from_utf8_lossy(&out);
        assert!(text.starts_with("HTTP/1.1 404 Not Found\r\n"), "{text}");
        assert!(text.contains("X-Keep: 1"));
        assert!(!text.to_ascii_lowercase().contains("keep-alive"));
        assert!(text.contains("Content-Length: 3"));
        assert!(text.contains("Cache-Control: no-store"));
    }

    #[test]
    fn rewrite_stream_uses_chunked_when_unknown() {
        let head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
        let out = rewrite_origin_head(head, None, &[], false, true);
        let text = String::from_utf8_lossy(&out);
        assert!(text.contains("Transfer-Encoding: chunked"), "{text}");
    }

    #[test]
    fn rewrite_stream_keeps_known_length() {
        let head = b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n";
        let out = rewrite_origin_head(head, None, &[], false, true);
        let text = String::from_utf8_lossy(&out);
        assert!(text.contains("Content-Length: 99"), "{text}");
        assert!(!text.contains("Transfer-Encoding"));
    }

    #[test]
    fn rewrite_drops_origin_cors_when_asked() {
        let head = b"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: *\r\n\r\n";
        let out = rewrite_origin_head(head, Some(b""), &[], true, true);
        assert!(!String::from_utf8_lossy(&out).contains("Access-Control"));
    }

    #[test]
    fn rewrite_204_forces_zero_length() {
        let head = b"HTTP/1.1 204 No Content\r\nContent-Length: 5\r\n\r\n";
        let out = rewrite_origin_head(head, None, &[], false, true);
        let text = String::from_utf8_lossy(&out);
        assert!(text.contains("Content-Length: 0"), "{text}");
        assert!(!text.contains("Transfer-Encoding"));
    }

    #[test]
    fn path_of_handles_absolute_form() {
        assert_eq!(path_of("http://a.test/x?y=1"), "/x?y=1");
        assert_eq!(path_of("https://a.test"), "/");
        assert_eq!(path_of("/already"), "/already");
        assert_eq!(path_of("bare"), "/bare");
    }

    fn cfg() -> ProxyConfig {
        ProxyConfig::default()
    }

    #[test]
    fn cors_echoes_origin() {
        let c = cfg();
        let head = b"GET / HTTP/1.1\r\nOrigin: https://a.test\r\n\r\n";
        let h = cors_headers(head, &c);
        assert!(h
            .iter()
            .any(|x| x == "Access-Control-Allow-Origin: https://a.test"));
        assert!(h.iter().any(|x| x.contains("Allow-Credentials: true")));
    }

    #[test]
    fn cors_wildcard_drops_credentials() {
        let mut c = cfg();
        c.cors_origin = Some("*".into());
        let head = b"GET / HTTP/1.1\r\nOrigin: https://a.test\r\n\r\n";
        let h = cors_headers(head, &c);
        assert!(h.iter().any(|x| x == "Access-Control-Allow-Origin: *"));
        assert!(!h.iter().any(|x| x.contains("Allow-Credentials")));
    }

    #[test]
    fn cors_disabled_returns_nothing() {
        let mut c = cfg();
        c.cors = false;
        let head = b"GET / HTTP/1.1\r\nOrigin: https://a.test\r\n\r\n";
        assert!(cors_headers(head, &c).is_empty());
        assert!(preflight_response(head, &c).is_none());
    }

    #[test]
    fn preflight_only_for_preflight() {
        let c = cfg();
        let plain = b"OPTIONS / HTTP/1.1\r\nOrigin: https://a.test\r\n\r\n";
        assert!(preflight_response(plain, &c).is_none());
        let real = b"OPTIONS / HTTP/1.1\r\nOrigin: https://a.test\r\nAccess-Control-Request-Method: POST\r\n\r\n";
        let r = preflight_response(real, &c).unwrap();
        let text = String::from_utf8_lossy(&r);
        assert!(text.starts_with("HTTP/1.1 204"));
        assert!(text.contains("Access-Control-Max-Age: 600"));
    }

    #[test]
    fn build_request_recomputes_length_and_host() {
        let head = b"POST /p HTTP/1.1\r\nHost: old\r\nContent-Length: 99\r\nConnection: keep-alive\r\nX-Forwarded-For: 1.1.1.1\r\n\r\n";
        let out = build_origin_request("POST", "/p", "new.test", head, b"abc", "2.2.2.2");
        let text = String::from_utf8_lossy(&out);
        assert!(text.contains("Host: new.test"));
        assert!(text.contains("Content-Length: 3"));
        assert!(!text.contains("Host: old"));
        assert!(text.contains("X-Forwarded-For: 1.1.1.1, 2.2.2.2"));
        assert!(text.contains("X-Real-IP: 2.2.2.2"));
        assert!(text.ends_with("abc"));
    }

    #[test]
    fn build_request_without_client_ip_keeps_prior_xff() {
        let head = b"GET / HTTP/1.1\r\nX-Forwarded-For: 1.1.1.1\r\n\r\n";
        let out = build_origin_request("GET", "/", "h", head, b"", "");
        let text = String::from_utf8_lossy(&out);
        assert!(text.contains("X-Forwarded-For: 1.1.1.1"));
        assert!(!text.contains("X-Real-IP"));
    }

    #[test]
    fn error_and_redirect_shapes() {
        let e = error_response(502, "Bad Gateway", &[]);
        let text = String::from_utf8_lossy(&e);
        assert!(text.starts_with("HTTP/1.1 502 Bad Gateway"));
        assert!(text.contains("Content-Length:"));

        let r = redirect_response("http://x/y", 302, &[]);
        let text = String::from_utf8_lossy(&r);
        assert!(text.contains("Location: http://x/y"));
        assert!(text.contains("Content-Length: 0"));
    }

    #[test]
    fn bytes_response_has_exact_length() {
        let r = bytes_response(200, "OK", b"hi", "text/plain", &[]);
        let text = String::from_utf8_lossy(&r);
        assert!(text.contains("Content-Length: 2"));
        assert!(r.ends_with(b"hi"));
    }
}
