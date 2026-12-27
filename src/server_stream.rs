//! The authenticated server stream: TLS-looking records around the inner protocol.
//!
//! - One read takes whatever the socket has, up to a full record and the next header.
//! - One write frames all of its records, then hands them over together.
//! - Written bytes are reported once framed, like a TLS stream; `poll_flush` delivers
//!   what the socket did not take.
//! - An empty buffer goes back to a per-thread spare, so an idle connection holds none.

use std::{
    cell::RefCell,
    io,
    ops::Range,
    pin::Pin,
    task::{ready, Context, Poll},
};

use bytes::{BufMut, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::{
    crypto::Hmac,
    protocol::{
        ALERT, APPLICATION_DATA, HMAC_SIZE, TLS_HEADER_SIZE, TLS_HMAC_HEADER_SIZE, TLS_MAJOR,
        TLS_MINOR_TLS12,
    },
};

/// Fits a full-size record plus the next header.
const READ_SIZE: usize = 20 * 1024;
/// Most plaintext a real TLS record carries. A larger record would stand out, and past
/// 64 KiB its length field would wrap.
const MAX_RECORD_DATA: usize = 16 * 1024;
/// Most plaintext one write takes.
const WRITE_BATCH: usize = 4 * MAX_RECORD_DATA;
const ALERT_SIZE: usize = 31;

/// Buffers kept per thread, and the largest one worth keeping.
const SPARES: usize = 2;
const SPARE_MAX: usize = WRITE_BATCH + 4 * 1024;

thread_local! {
    static SPARE: RefCell<Vec<BytesMut>> = const { RefCell::new(Vec::new()) };
}

fn take_spare() -> BytesMut {
    SPARE
        .try_with(|s| s.borrow_mut().pop())
        .ok()
        .flatten()
        .unwrap_or_default()
}

fn park_spare(mut buf: BytesMut) {
    if (1..=SPARE_MAX).contains(&buf.capacity()) {
        buf.clear();
        let _ = SPARE.try_with(|s| {
            let mut s = s.borrow_mut();
            if s.len() < SPARES {
                s.push(buf);
            }
        });
    }
}

/// A wrapped stream that implements AsyncRead/AsyncWrite for ShadowTLS server.
///
/// This stream handles the ShadowTLS V3 protocol automatically:
/// - Writes are wrapped with TLS application data framing and HMAC (server -> client)
/// - Reads unwrap TLS frames and verify HMAC (client -> server)
///
/// Like any buffering stream, call `flush` after the last write.
///
/// # Example
/// ```ignore
/// let server = ShadowTlsServer::new(...);
/// let client_stream = listener.accept().await?;
/// let (mut stream, initial_data) = server.accept(client_stream, |addr| {
///     TcpStream::connect(addr)
/// }).await?;
///
/// // Handle initial_data first if needed
/// process(&initial_data);
///
/// // Now use stream like a normal async stream
/// let mut buf = [0u8; 1024];
/// let n = stream.read(&mut buf).await?;
/// stream.write_all(b"response").await?;
/// stream.flush().await?;
/// ```
pub struct ShadowTlsServerStream<S> {
    inner: S,
    /// HMAC for adding to outgoing data (server -> client)
    hmac_write: Hmac,
    /// HMAC for verifying incoming data (client -> server)
    hmac_read: Hmac,
    /// Whether to send alert on close (TLS 1.2 mode)
    alert_enabled: bool,

    /// `read_buf[read_pos..]` is received data not decoded yet.
    read_buf: BytesMut,
    read_pos: usize,
    /// Verified payload in `read_buf`, before `read_pos`, not handed out yet.
    payload: Range<usize>,
    read_closed: bool,

    /// `write_buf[write_pos..]` is framed data the socket has not taken yet.
    write_buf: BytesMut,
    write_pos: usize,
}

impl<S> ShadowTlsServerStream<S> {
    /// Create a new ShadowTlsServerStream.
    pub(crate) fn new(inner: S, hmac_write: Hmac, hmac_read: Hmac, alert_enabled: bool) -> Self {
        Self {
            inner,
            hmac_write,
            hmac_read,
            alert_enabled,
            read_buf: BytesMut::new(),
            read_pos: 0,
            payload: 0..0,
            read_closed: false,
            write_buf: BytesMut::new(),
            write_pos: 0,
        }
    }

    /// Get a reference to the inner stream.
    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    /// Get a mutable reference to the inner stream.
    ///
    /// Reading from it directly loses data this stream has already buffered.
    pub fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }

    /// Consume this stream and return the inner stream, dropping any buffered data.
    pub fn into_inner(self) -> S {
        self.inner
    }

    fn release_read_buf(&mut self) {
        park_spare(std::mem::take(&mut self.read_buf));
        self.read_pos = 0;
    }

    /// Size of the record at `read_pos`, once its header is there.
    fn record_size(&self) -> Option<usize> {
        let header = self.read_buf[self.read_pos..].first_chunk::<TLS_HEADER_SIZE>()?;
        Some(TLS_HEADER_SIZE + usize::from(u16::from_be_bytes([header[3], header[4]])))
    }

    /// Verify the complete record of `size` bytes at `read_pos` and step over it.
    /// `false` closes the read side.
    fn open_record(&mut self, size: usize) -> bool {
        let start = self.read_pos;
        let record = &self.read_buf[start..start + size];
        match record[0] {
            APPLICATION_DATA => {}
            ALERT => {
                tracing::debug!("received alert, closing stream");
                return false;
            }
            other => {
                tracing::debug!("unexpected frame type: {}", other);
                return false;
            }
        }
        if size < TLS_HMAC_HEADER_SIZE {
            tracing::debug!("application data too short");
            return false;
        }
        let (header, data) = record.split_at(TLS_HMAC_HEADER_SIZE);
        self.hmac_read.update(data);
        let tag = self.hmac_read.finalize();
        self.hmac_read.update(&tag);
        if header[TLS_HEADER_SIZE..] != tag {
            tracing::debug!("HMAC verification failed");
            return false;
        }
        self.payload = start + TLS_HMAC_HEADER_SIZE..start + size;
        self.read_pos += size;
        true
    }

    /// Frame a prefix of `data` into the empty `write_buf` and return its length.
    fn frame(&mut self, data: &[u8]) -> usize {
        let n = data.len().min(WRITE_BATCH);
        debug_assert!(self.write_buf.is_empty());
        self.write_buf = take_spare();
        self.write_buf
            .reserve(n + n.div_ceil(MAX_RECORD_DATA) * TLS_HMAC_HEADER_SIZE);
        for chunk in data[..n].chunks(MAX_RECORD_DATA) {
            self.hmac_write.update(chunk);
            let tag = self.hmac_write.finalize();
            self.hmac_write.update(&tag);
            self.write_buf
                .put_slice(&[APPLICATION_DATA, TLS_MAJOR, TLS_MINOR_TLS12]);
            self.write_buf.put_u16((HMAC_SIZE + chunk.len()) as u16);
            self.write_buf.put_slice(&tag);
            self.write_buf.put_slice(chunk);
        }
        n
    }
}

impl<S: AsyncRead + Unpin> ShadowTlsServerStream<S> {
    /// Read more of a record that needs `need` bytes from `read_pos`.
    /// `false` = the stream ended.
    fn poll_fill(&mut self, cx: &mut Context<'_>, need: usize) -> Poll<io::Result<bool>> {
        let have = self.read_buf.len() - self.read_pos;
        if self.read_buf.capacity() == 0 {
            self.read_buf = take_spare();
        }
        // Move a short remainder too, or the next read gets only the buffer's tail.
        if have <= 64 || self.read_pos + need > self.read_buf.capacity() {
            self.read_buf.copy_within(self.read_pos.., 0);
            self.read_buf.truncate(have);
            self.read_pos = 0;
            let want = need.max(READ_SIZE);
            if self.read_buf.capacity() < want {
                self.read_buf.reserve(want - have);
            }
        }
        let mut dst = ReadBuf::uninit(self.read_buf.spare_capacity_mut());
        match Pin::new(&mut self.inner).poll_read(cx, &mut dst) {
            Poll::Ready(result) => {
                let n = dst.filled().len();
                result?;
                // SAFETY: `poll_read` initialised the first `n` spare bytes.
                unsafe { self.read_buf.advance_mut(n) };
                Poll::Ready(Ok(n > 0))
            }
            Poll::Pending => {
                if have == 0 {
                    self.release_read_buf();
                }
                Poll::Pending
            }
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ShadowTlsServerStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.payload.is_empty() {
                let n = this.payload.len().min(buf.remaining());
                buf.put_slice(&this.read_buf[this.payload.start..this.payload.start + n]);
                this.payload.start += n;
                return Poll::Ready(Ok(()));
            }
            if this.read_closed {
                return Poll::Ready(Ok(()));
            }
            let size = this.record_size();
            let open = match size {
                Some(size) if this.read_buf.len() - this.read_pos >= size => this.open_record(size),
                _ => ready!(this.poll_fill(cx, size.unwrap_or(TLS_HEADER_SIZE)))?,
            };
            if !open {
                this.read_closed = true;
                this.release_read_buf();
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> ShadowTlsServerStream<S> {
    /// Hand everything framed so far to the socket.
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_pos < self.write_buf.len() {
            let rest = &self.write_buf[self.write_pos..];
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, rest))?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write frame",
                )));
            }
            self.write_pos += n;
        }
        park_spare(std::mem::take(&mut self.write_buf));
        self.write_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ShadowTlsServerStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(this.poll_drain(cx))?;
        let n = this.frame(buf);
        // The bytes are ours now, so a full socket must not look like an unfinished write.
        if let Poll::Ready(Err(e)) = this.poll_drain(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if std::mem::take(&mut this.alert_enabled) {
            let mut alert = [0u8; ALERT_SIZE];
            alert[..3].copy_from_slice(&[ALERT, TLS_MAJOR, TLS_MINOR_TLS12]);
            alert[4] = (ALERT_SIZE - TLS_HEADER_SIZE) as u8;
            rand::fill(&mut alert[TLS_HEADER_SIZE..]);
            this.write_buf.extend_from_slice(&alert);
        }
        // Close the inner stream even if the rest cannot be written.
        if ready!(this.poll_drain(cx)).is_err() {
            this.write_buf.clear();
            this.write_pos = 0;
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::task::Waker;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Records the size of every write and takes at most `room` more bytes.
    #[derive(Default)]
    struct Sock {
        input: Vec<u8>,
        taken: usize,
        /// Most bytes one read returns; 0 = no limit.
        read_max: usize,
        eof: bool,
        reads: usize,
        output: Vec<u8>,
        writes: Vec<usize>,
        room: Option<usize>,
        broken: bool,
        shut: bool,
    }

    impl AsyncRead for Sock {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            self.reads += 1;
            let left = self.input.len() - self.taken;
            if left == 0 && !self.eof {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let cap = if self.read_max == 0 { left } else { self.read_max };
            let n = left.min(cap).min(buf.remaining());
            buf.put_slice(&self.input[self.taken..self.taken + n]);
            self.taken += n;
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Sock {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.broken {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            let n = buf.len().min(self.room.unwrap_or(usize::MAX));
            if n == 0 {
                return Poll::Pending;
            }
            if let Some(room) = &mut self.room {
                *room -= n;
            }
            self.output.extend_from_slice(&buf[..n]);
            self.writes.push(n);
            Poll::Ready(Ok(n))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.shut = true;
            Poll::Ready(Ok(()))
        }
    }

    fn hmac(label: &[u8]) -> Hmac {
        Hmac::new("secret", (b"random", label))
    }

    fn stream(sock: Sock, alert: bool) -> ShadowTlsServerStream<Sock> {
        ShadowTlsServerStream::new(sock, hmac(b"S"), hmac(b"C"), alert)
    }

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 31 % 251) as u8).collect()
    }

    /// Independent encoder: one record per item.
    fn encode(label: &[u8], items: &[&[u8]]) -> Vec<u8> {
        let mut mac = hmac(label);
        let mut out = Vec::new();
        for item in items {
            mac.update(item);
            let tag = mac.finalize();
            mac.update(&tag);
            out.extend_from_slice(&[0x17, 3, 3]);
            out.extend_from_slice(&((item.len() + 4) as u16).to_be_bytes());
            out.extend_from_slice(&tag);
            out.extend_from_slice(item);
        }
        out
    }

    #[tokio::test]
    async fn reads_records_of_every_size_in_any_pieces() {
        let big = pattern(65531);
        let mid = pattern(16384);
        let items: [&[u8]; 6] = [b"a", &mid, b"", &big, b"tail", &mid];
        let want = items.concat();
        for read_max in [0, 1, 4, 5, 9, 1460, 20000] {
            let mut s = stream(
                Sock {
                    input: encode(b"C", &items),
                    read_max,
                    eof: true,
                    ..Default::default()
                },
                false,
            );
            let mut got = Vec::new();
            s.read_to_end(&mut got).await.unwrap();
            assert!(got == want, "read_max {read_max}: {} bytes", got.len());
            assert_eq!(s.read_buf.capacity(), 0, "nothing is held after EOF");
        }
    }

    #[tokio::test]
    async fn one_read_takes_many_records() {
        let item = pattern(1000);
        let mut s = stream(
            Sock {
                input: encode(b"C", &[item.as_slice(); 16]),
                eof: true,
                ..Default::default()
            },
            false,
        );
        let mut got = Vec::new();
        s.read_to_end(&mut got).await.unwrap();
        assert_eq!(got.len(), 16000);
        assert_eq!(s.inner.reads, 2, "one for the data, one for EOF");
    }

    #[test]
    fn an_idle_stream_holds_no_buffer() {
        let mut s = stream(
            Sock {
                input: encode(b"C", &[b"hello"]),
                ..Default::default()
            },
            false,
        );
        let mut cx = Context::from_waker(Waker::noop());
        let mut mem = [0; 16];
        let mut buf = ReadBuf::new(&mut mem);
        assert!(Pin::new(&mut s).poll_read(&mut cx, &mut buf).is_ready());
        assert_eq!(buf.filled(), b"hello");
        assert!(Pin::new(&mut s).poll_read(&mut cx, &mut buf).is_pending());
        assert_eq!(s.read_buf.capacity(), 0);
        assert!(Pin::new(&mut s).poll_write(&mut cx, b"x").is_ready());
        assert_eq!(s.write_buf.capacity(), 0);
    }

    #[tokio::test]
    async fn bad_records_end_the_stream_after_the_good_ones() {
        let good = encode(b"C", &[b"good"]);
        let mut tampered = encode(b"C", &[b"good", b"evil"]);
        *tampered.last_mut().unwrap() ^= 1;
        let with = |tail: &[u8]| [&good[..], tail].concat();
        for (name, input) in [
            ("tampered", tampered),
            ("alert", with(&[0x15, 3, 3, 0, 2, 1, 0])),
            ("handshake", with(&[0x16, 3, 3, 0, 1, 0])),
            ("no room for a tag", with(&[0x17, 3, 3, 0, 3, 0, 0, 0])),
            ("cut in the header", with(&[0x17, 3])),
            ("cut in the body", with(&[0x17, 3, 3, 0, 9, 1])),
        ] {
            let mut s = stream(
                Sock {
                    input,
                    eof: true,
                    ..Default::default()
                },
                false,
            );
            let mut got = Vec::new();
            s.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, b"good", "{name}");
            assert_eq!(s.read(&mut [0; 8]).await.unwrap(), 0, "{name}: stays closed");
        }
    }

    #[tokio::test]
    async fn a_large_write_is_split_into_tls_sized_records() {
        let data = pattern(100_000);
        let mut s = stream(Sock::default(), false);
        s.write_all(&data).await.unwrap();
        s.flush().await.unwrap();
        let mut chunks: Vec<&[u8]> = Vec::new();
        for part in data.chunks(WRITE_BATCH) {
            chunks.extend(part.chunks(MAX_RECORD_DATA));
        }
        assert!(s.inner.output == encode(b"S", &chunks));
        assert_eq!(s.inner.writes.len(), 2, "one socket write per accepted write");
    }

    /// The data of a write must go out exactly once, whatever the caller does after a
    /// full socket.
    #[test]
    fn a_full_socket_neither_loses_nor_repeats_data() {
        let mut s = stream(
            Sock {
                room: Some(7),
                ..Default::default()
            },
            false,
        );
        let mut cx = Context::from_waker(Waker::noop());
        let first = Pin::new(&mut s).poll_write(&mut cx, b"first");
        assert!(matches!(first, Poll::Ready(Ok(5))), "{first:?}");
        assert!(Pin::new(&mut s).poll_write(&mut cx, b"other").is_pending());
        assert!(Pin::new(&mut s).poll_flush(&mut cx).is_pending());
        s.inner.room = None;
        assert!(Pin::new(&mut s).poll_flush(&mut cx).is_ready());
        let next = Pin::new(&mut s).poll_write(&mut cx, b"second!");
        assert!(matches!(next, Poll::Ready(Ok(7))), "{next:?}");
        assert_eq!(s.inner.output, encode(b"S", &[b"first", b"second!"]));
    }

    #[tokio::test]
    async fn shutdown_sends_pending_data_then_one_alert() {
        let mut s = stream(
            Sock {
                room: Some(3),
                ..Default::default()
            },
            true,
        );
        let mut cx = Context::from_waker(Waker::noop());
        assert!(Pin::new(&mut s).poll_write(&mut cx, b"last").is_ready());
        assert!(Pin::new(&mut s).poll_shutdown(&mut cx).is_pending());
        assert!(!s.inner.shut);
        s.inner.room = None;
        s.shutdown().await.unwrap();
        s.shutdown().await.unwrap();
        let data = encode(b"S", &[b"last"]);
        assert_eq!(s.inner.output[..data.len()], data);
        let alert = &s.inner.output[data.len()..];
        assert_eq!(alert.len(), ALERT_SIZE);
        assert_eq!(alert[..5], [0x15, 3, 3, 0, 26]);
        assert!(s.inner.shut);
    }

    #[tokio::test]
    async fn a_broken_socket_fails_writes_but_still_shuts_down() {
        let mut s = stream(
            Sock {
                broken: true,
                ..Default::default()
            },
            true,
        );
        let e = s.write_all(b"x").await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::BrokenPipe);
        assert!(s.flush().await.is_err());
        s.shutdown().await.unwrap();
        assert!(s.inner.shut);
    }
}
