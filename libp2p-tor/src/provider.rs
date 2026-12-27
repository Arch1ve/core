use arti_client::DataStream;
use futures::{AsyncRead, AsyncWrite};
use tokio::io::{AsyncRead as TokioAsyncRead, AsyncWrite as TokioAsyncWrite, ReadBuf};
use tokio::net::TcpStream;

#[derive(Debug)]
enum TorStreamInner {
    Arti(Box<DataStream>),
    Socks5(TcpStream),
}

#[derive(Debug)]
pub struct TokioTorStream {
    inner: TorStreamInner,
}

impl From<DataStream> for TokioTorStream {
    fn from(inner: DataStream) -> Self {
        Self {
            inner: TorStreamInner::Arti(Box::new(inner)),
        }
    }
}

impl From<TcpStream> for TokioTorStream {
    fn from(inner: TcpStream) -> Self {
        Self {
            inner: TorStreamInner::Socks5(inner),
        }
    }
}

impl AsyncRead for TokioTorStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut [u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let mut read_buf = ReadBuf::new(buf);
        match &mut self.inner {
            TorStreamInner::Arti(s) => {
                futures::ready!(TokioAsyncRead::poll_read(
                    std::pin::Pin::new(s),
                    cx,
                    &mut read_buf
                ))?;
            }
            TorStreamInner::Socks5(s) => {
                futures::ready!(TokioAsyncRead::poll_read(
                    std::pin::Pin::new(s),
                    cx,
                    &mut read_buf
                ))?;
            }
        }
        std::task::Poll::Ready(Ok(read_buf.filled().len()))
    }
}

impl AsyncWrite for TokioTorStream {
    #[inline]
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match &mut self.inner {
            TorStreamInner::Arti(s) => TokioAsyncWrite::poll_write(std::pin::Pin::new(s), cx, buf),
            TorStreamInner::Socks5(s) => {
                TokioAsyncWrite::poll_write(std::pin::Pin::new(s), cx, buf)
            }
        }
    }

    #[inline]
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut self.inner {
            TorStreamInner::Arti(s) => TokioAsyncWrite::poll_flush(std::pin::Pin::new(s), cx),
            TorStreamInner::Socks5(s) => TokioAsyncWrite::poll_flush(std::pin::Pin::new(s), cx),
        }
    }

    #[inline]
    fn poll_close(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut self.inner {
            TorStreamInner::Arti(s) => TokioAsyncWrite::poll_shutdown(std::pin::Pin::new(s), cx),
            TorStreamInner::Socks5(s) => TokioAsyncWrite::poll_shutdown(std::pin::Pin::new(s), cx),
        }
    }

    #[inline]
    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match &mut self.inner {
            TorStreamInner::Arti(s) => {
                TokioAsyncWrite::poll_write_vectored(std::pin::Pin::new(s), cx, bufs)
            }
            TorStreamInner::Socks5(s) => {
                TokioAsyncWrite::poll_write_vectored(std::pin::Pin::new(s), cx, bufs)
            }
        }
    }
}
