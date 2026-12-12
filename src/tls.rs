//! TLS 通道：把已经读到的 ClientHello 字节喂回 rustls。
//!
//! 为什么不能直接 `TlsAcceptor::accept(stream)`：ClientHello 已经被
//! [`crate::hello::read_client_hello`] 从 socket 里读走了，用标准封装再接管
//! 就会错过这段握手数据。这里用 rustls 的 `ServerConnection` 手动驱动：
//! 先 `read_tls` 喂入已读字节，再按 wants_write / WouldBlock 推进读写，
//! 和原来 Python 版用 MemoryBIO 的写法一一对应。

use std::io;
use std::sync::Arc;

use rustls::{ClientConnection, ServerConnection};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// 一条已经完成（或正在）TLS 握手的通道，底下是任意字节流。
pub struct TlsChannel<S> {
    conn: Conn,
    io: S,
    /// 已经读进来、还没喂给 rustls 的密文
    pending_in: Vec<u8>,
    /// 已经从 rustls 抽出、还没交给调用方的明文。
    ///
    /// rustls 的 `received_plaintext` 缓冲有 64 KB 上限（`DEFAULT_BUFFER_LIMIT`），
    /// 一旦满了，下一次 `read_tls` 直接报 `received plaintext buffer full`。
    /// 所以每次 `process_new_packets` 之后必须马上把明文抽到这里，让 rustls
    /// 那边的缓冲始终接近空——这正是 rustls 文档要求的第三条约定。
    plain_buf: Vec<u8>,
    /// 对端已经发了 close_notify（或异常断开），不再有明文可读。
    peer_closed: bool,
}

enum Conn {
    Server(Box<ServerConnection>),
    Client(Box<ClientConnection>),
}

impl Conn {
    fn wants_write(&self) -> bool {
        match self {
            Conn::Server(c) => c.wants_write(),
            Conn::Client(c) => c.wants_write(),
        }
    }

    fn is_handshaking(&self) -> bool {
        match self {
            Conn::Server(c) => c.is_handshaking(),
            Conn::Client(c) => c.is_handshaking(),
        }
    }

    fn read_tls(&mut self, rd: &mut dyn io::Read) -> io::Result<usize> {
        match self {
            Conn::Server(c) => c.read_tls(rd),
            Conn::Client(c) => c.read_tls(rd),
        }
    }

    fn write_tls(&mut self, wr: &mut dyn io::Write) -> io::Result<usize> {
        match self {
            Conn::Server(c) => c.write_tls(wr),
            Conn::Client(c) => c.write_tls(wr),
        }
    }

    fn process_new_packets(&mut self) -> Result<(), io::Error> {
        let r = match self {
            Conn::Server(c) => c.process_new_packets(),
            Conn::Client(c) => c.process_new_packets(),
        };
        r.map(|_| ())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
    }

    fn read_plain(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Conn::Server(c) => std::io::Read::read(&mut c.reader(), buf),
            Conn::Client(c) => std::io::Read::read(&mut c.reader(), buf),
        }
    }

    fn write_plain(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Conn::Server(c) => std::io::Write::write(&mut c.writer(), buf),
            Conn::Client(c) => std::io::Write::write(&mut c.writer(), buf),
        }
    }

    fn send_close_notify(&mut self) {
        match self {
            Conn::Server(c) => c.send_close_notify(),
            Conn::Client(c) => c.send_close_notify(),
        }
    }
}

impl<S> TlsChannel<S> {
    /// 服务端通道：`preseed` 是被提前读走的 ClientHello 原始字节。
    pub fn server(
        config: Arc<rustls::ServerConfig>,
        preseed: Vec<u8>,
        io: S,
    ) -> Result<Self, io::Error> {
        let conn = ServerConnection::new(config)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        Ok(Self {
            conn: Conn::Server(Box::new(conn)),
            io,
            pending_in: preseed,
            plain_buf: Vec::new(),
            peer_closed: false,
        })
    }

    /// 客户端通道：`preseed` 是从上游隧道里多读到的字节（CONNECT 响应的残留）。
    pub fn client(
        config: Arc<rustls::ClientConfig>,
        server_name: rustls_pki_types::ServerName<'static>,
        preseed: Vec<u8>,
        io: S,
    ) -> Result<Self, io::Error> {
        let conn = ClientConnection::new(config, server_name)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        Ok(Self {
            conn: Conn::Client(Box::new(conn)),
            io,
            pending_in: preseed,
            plain_buf: Vec::new(),
            peer_closed: false,
        })
    }

    pub fn is_handshaking(&self) -> bool {
        self.conn.is_handshaking()
    }
}

impl<S> TlsChannel<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    /// 推进握手直到完成。
    pub async fn handshake(&mut self) -> io::Result<()> {
        loop {
            self.feed_pending()?;
            self.flush_tls().await?;
            if !self.conn.is_handshaking() {
                return Ok(());
            }
            if self.pending_in.is_empty() {
                self.fill().await?;
            }
        }
    }

    /// 把 rustls 里已解密的明文全部抽到 self.plain_buf。
    ///
    /// rustls 文档对 `read_tls` 有三条约定，缺一不可：
    ///   1. 每次 `read_tls` 成功后调 `process_new_packets`（清空 deframer 缓冲）
    ///   2. `process_new_packets` 后用 `reader()` 把明文读走（清空明文缓冲）
    ///   3. `read_tls` 返回 Ok(0) 表示收到 close_notify
    ///
    /// 我一开始只做了第 1 条，结果 `feed_pending` 连续喂密文、连续 process，
    /// 却从不抽走明文。rustls 的 `received_plaintext` 缓冲上限是 64 KB
    /// （`DEFAULT_BUFFER_LIMIT`），一满，下一次 `read_tls` 就报：
    ///
    /// ```text
    /// received plaintext buffer full
    /// ```
    ///
    /// 日志里的 `读源站正文失败: received plaintext buffer full` 就是它。
    /// 现在每次 process 后立刻抽干，rustls 那侧就永远接近空。
    fn drain_plain(&mut self) -> io::Result<()> {
        let mut tmp = [0u8; 16384];
        loop {
            match self.conn.read_plain(&mut tmp) {
                Ok(0) => {
                    // 收到 close_notify，之后不会再有明文
                    self.peer_closed = true;
                    break;
                }
                Ok(n) => self.plain_buf.extend_from_slice(&tmp[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                    // 对端没发 close_notify 就断了 TCP
                    self.peer_closed = true;
                    break;
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// 把 pending_in 喂给 rustls，每喂一块就立刻处理并抽走明文。
    fn feed_pending(&mut self) -> io::Result<()> {
        if self.pending_in.is_empty() {
            return Ok(());
        }
        let data = std::mem::take(&mut self.pending_in);
        let mut cursor = std::io::Cursor::new(data);
        while (cursor.position() as usize) < cursor.get_ref().len() {
            let n = self.conn.read_tls(&mut cursor)?;
            if n == 0 {
                // close_notify 已收到，不再读
                self.peer_closed = true;
                break;
            }
            self.conn.process_new_packets()?;
            // 关键：立刻把明文抽走，否则 64 KB 明文缓冲会溢出
            self.drain_plain()?;
        }
        Ok(())
    }

    /// 从底层读一段密文进 pending_in。
    async fn fill(&mut self) -> io::Result<()> {
        let mut buf = [0u8; 16384];
        let n = self.io.read(&mut buf).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "对端在 TLS 握手/读请求过程中关闭",
            ));
        }
        self.pending_in.extend_from_slice(&buf[..n]);
        Ok(())
    }

    /// 把 rustls 待写的密文全部写到底层。
    async fn flush_tls(&mut self) -> io::Result<()> {
        loop {
            if !self.conn.wants_write() {
                return Ok(());
            }
            let mut out = Vec::new();
            while self.conn.wants_write() {
                if self.conn.write_tls(&mut out)? == 0 {
                    break;
                }
            }
            if out.is_empty() {
                return Ok(());
            }
            self.io.write_all(&out).await?;
            self.io.flush().await?;
        }
    }

    /// 读一段明文。返回空表示对端正常关闭（close_notify）。
    pub async fn read(&mut self, max: usize) -> io::Result<Vec<u8>> {
        loop {
            // 先把能写的写掉（握手尾声、会话票据、key update）
            self.flush_tls().await?;

            // 已经解密、还没交给调用方的明文优先返回。
            // 注意要一次性尽量多拿：plain_buf 里可能已经攒了好几 KB，
            // 如果每次只返回 max 字节、剩下的留在 buf 里，下一轮又会
            // 走到这里先吐旧的——逻辑没错，但要在开头先检查。
            if !self.plain_buf.is_empty() {
                let n = max.max(1).min(self.plain_buf.len());
                let out: Vec<u8> = self.plain_buf.drain(..n).collect();
                return Ok(out);
            }

            // 明文已空，且对端已关闭：真正的 EOF
            if self.peer_closed {
                return Ok(Vec::new());
            }

            // 把新读到的密文喂进去（内部会 process + 抽明文）
            self.feed_pending()?;
            if !self.plain_buf.is_empty() {
                let n = max.max(1).min(self.plain_buf.len());
                let out: Vec<u8> = self.plain_buf.drain(..n).collect();
                return Ok(out);
            }
            if self.peer_closed {
                return Ok(Vec::new());
            }

            // 还是没有明文，从 socket 再读一段密文
            self.fill().await?;
        }
    }

    /// 写一段明文。
    pub async fn write(&mut self, data: &[u8]) -> io::Result<()> {
        let mut rest = data;
        while !rest.is_empty() {
            match self.conn.write_plain(rest) {
                Ok(0) => {
                    // rustls 的内部缓冲满了，先把密文吐出去再试
                    self.flush_tls().await?;
                    if self.conn.wants_write() {
                        continue;
                    }
                    return Err(io::Error::new(io::ErrorKind::WriteZero, "TLS 写不进数据"));
                }
                Ok(n) => {
                    rest = &rest[n..];
                    self.flush_tls().await?;
                }
                Err(e) => return Err(e),
            }
        }
        self.flush_tls().await
    }

    /// 发 close_notify，不关闭底层 socket。
    pub async fn shutdown(&mut self) {
        self.conn.send_close_notify();
        let _ = self.flush_tls().await;
    }

    /// 取出底层流（用于半关闭等场景）。
    pub fn into_inner(self) -> S {
        self.io
    }
}
