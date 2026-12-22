use std::{
    fmt,
    future::Future,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
    time::Instant,
};

use async_io::{Async, Timer};

use super::{AsyncTimer, AsyncUdpSocket, Runtime, UdpSender, log_sendmsg_error};

/// A Quinn runtime for smol
#[derive(Debug)]
pub struct SmolRuntime;

impl Runtime for SmolRuntime {
    fn new_timer(&self, t: Instant) -> Pin<Box<dyn AsyncTimer>> {
        Box::pin(Timer::at(t))
    }

    fn spawn(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>) {
        ::smol::spawn(future).detach();
    }

    fn wrap_udp_socket(&self, sock: std::net::UdpSocket) -> io::Result<Box<dyn AsyncUdpSocket>> {
        Ok(Box::new(Arc::new(UdpSocketInner {
            inner: udp::UdpSocketState::new((&sock).into())?,
            io: Async::new_nonblocking(sock)?,
        })))
    }
}

impl AsyncTimer for Timer {
    fn reset(mut self: Pin<&mut Self>, t: Instant) {
        self.set_at(t)
    }

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        Future::poll(self, cx).map(|_| ())
    }
}

#[derive(Debug)]
struct UdpSocketInner {
    io: Async<std::net::UdpSocket>,
    inner: udp::UdpSocketState,
}

impl AsyncUdpSocket for Arc<UdpSocketInner> {
    fn create_sender(&self) -> Pin<Box<dyn UdpSender>> {
        Box::pin(SmolSender::new(self.clone()))
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            ready!(self.io.poll_readable(cx))?;
            match self.inner.recv((&self.io).into(), bufs, meta) {
                Ok(res) => return Poll::Ready(Ok(res)),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }

    fn local_addr(&self) -> io::Result<std::net::SocketAddr> {
        self.io.as_ref().local_addr()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.gro_segments()
    }
}

struct SmolSender {
    socket: Arc<UdpSocketInner>,
    writable: Option<Pin<Box<dyn Future<Output = io::Result<()>> + Send + Sync>>>,
    last_send_error: Option<Instant>,
}

impl SmolSender {
    fn new(socket: Arc<UdpSocketInner>) -> Self {
        Self {
            socket,
            writable: None,
            last_send_error: None,
        }
    }

    // Inject the send operation so tests can force WouldBlock without filling a UDP buffer.
    fn poll_send_with(
        &mut self,
        transmit: &udp::Transmit<'_>,
        cx: &mut Context<'_>,
        mut try_send: impl FnMut(&UdpSocketInner) -> io::Result<()>,
    ) -> Poll<io::Result<()>> {
        // respond() polls once per packet. Even on a writable socket, a fresh writable()
        // future or one left by a previous packet can return Pending.
        while let Err(e) = try_send(&self.socket) {
            if e.kind() != io::ErrorKind::WouldBlock {
                log_sendmsg_error(&mut self.last_send_error, &e, transmit);
                break;
            }

            // Each sender needs its own waker, so we can't use poll_writable().
            let waiter = self.writable.get_or_insert_with(|| {
                let socket = self.socket.clone();
                Box::pin(async move { socket.io.writable().await })
            });
            let result = ready!(waiter.as_mut().poll(cx));
            self.writable = None;
            result?;
        }
        self.writable = None;
        Poll::Ready(Ok(()))
    }
}

impl UdpSender for SmolSender {
    fn poll_send(
        mut self: Pin<&mut Self>,
        transmit: &udp::Transmit<'_>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        self.poll_send_with(transmit, cx, |socket| {
            socket.inner.try_send((&socket.io).into(), transmit)
        })
    }

    fn max_transmit_segments(&self) -> usize {
        self.socket.inner.max_gso_segments()
    }
}

impl fmt::Debug for SmolSender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SmolSender")
    }
}

#[cfg(test)]
mod tests {
    use std::{
        future,
        io::ErrorKind,
        net::{Ipv4Addr, UdpSocket},
        sync::mpsc,
        task::{Wake, Waker},
        time::Duration,
    };

    use super::*;

    #[test]
    fn one_shot_send_with_pending_waiter() {
        let (mut sender, peer, mut tx) = setup();
        // The socket is writable again, but the previous waiter is still pending.
        sender.writable = Some(Box::pin(future::pending()));
        let mut cx = Context::from_waker(Waker::noop());
        peer.set_read_timeout(Some(TIMEOUT)).unwrap();

        for contents in [tx.contents, b"next"] {
            tx.contents = contents;
            assert!(matches!(
                Pin::new(&mut sender).poll_send(&tx, &mut cx),
                Poll::Ready(Ok(()))
            ));
            assert!(sender.writable.is_none());
            let mut buf = [0; 16];
            let n = peer.recv(&mut buf).unwrap();
            assert_eq!(&buf[..n], contents);
        }
    }

    #[test]
    fn would_block_wakes_sender() {
        let (mut sender, _peer, tx) = setup();
        // Force a retry on the first poll. Stay blocked to get real async-io wakeups.
        sender.writable = Some(Box::pin(future::ready(Ok(()))));
        for round in 0..3 {
            let (waker, woke) = on_wake(|| ());
            let mut cx = Context::from_waker(&waker);
            let mut sends = 0;
            let result = sender.poll_send_with(&tx, &mut cx, |_| {
                sends += 1;
                assert!(sends <= 2, "busy loop");
                Err(ErrorKind::WouldBlock.into())
            });
            assert!(sends > 0, "send was skipped");
            if round == 0 {
                assert_eq!(sends, 2, "no retry after writability");
            }
            assert!(result.is_pending());
            assert!(sender.last_send_error.is_none());
            woke.recv_timeout(TIMEOUT).expect("sender was not woken");
        }
    }

    #[test]
    fn blocked_senders_keep_separate_wakers() {
        let (sender, _peer, tx) = setup();
        let socket = sender.socket.clone();

        // async-io 2.6 holds the reactor lock while waking tasks. Register both
        // senders and check for waker replacement in the same callback, before
        // the reactor can deliver another writability event.
        let (register, registered) = on_wake(move || {
            let block = |sender: &mut SmolSender, waker: &Waker| {
                sender.poll_send_with(&tx, &mut Context::from_waker(waker), |_| {
                    Err(ErrorKind::WouldBlock.into())
                })
            };
            let (waker, woke) = on_wake(|| ());
            let mut connection = SmolSender::new(socket.clone());
            let mut endpoint = SmolSender::new(socket.clone());
            let first = block(&mut connection, &waker);
            let second = block(&mut endpoint, Waker::noop());
            drop(waker);
            drop(endpoint);
            (first, second, woke.try_recv(), woke, connection)
        });

        let mut trigger = sender.socket.io.writable();
        let mut cx = Context::from_waker(&register);
        assert!(Pin::new(&mut trigger).poll(&mut cx).is_pending());
        let (first, second, early, woke, _connection) = registered.recv_timeout(TIMEOUT).unwrap();
        assert!(first.is_pending() && second.is_pending());
        assert_eq!(
            early,
            Err(mpsc::TryRecvError::Empty),
            "endpoint displaced the connection waker"
        );
        woke.recv_timeout(TIMEOUT)
            .expect("connection lost its wakeup");
    }

    #[test]
    fn readiness_error_clears_waiter() {
        let (mut sender, _peer, tx) = setup();
        let mut cx = Context::from_waker(Waker::noop());
        sender.writable = Some(Box::pin(future::ready(Err(ErrorKind::BrokenPipe.into()))));

        let result = sender.poll_send_with(&tx, &mut cx, |_| Err(ErrorKind::WouldBlock.into()));
        assert!(matches!(result, Poll::Ready(Err(e)) if e.kind() == ErrorKind::BrokenPipe));
        assert!(sender.writable.is_none());
    }

    #[test]
    fn non_would_block_send_errors_are_logged_and_ignored() {
        let (mut sender, _peer, tx) = setup();
        let mut cx = Context::from_waker(Waker::noop());
        sender.writable = Some(Box::pin(future::pending()));

        let result =
            sender.poll_send_with(&tx, &mut cx, |_| Err(ErrorKind::PermissionDenied.into()));
        assert!(matches!(result, Poll::Ready(Ok(()))));
        assert!(sender.last_send_error.is_some());
        assert!(sender.writable.is_none());
    }

    fn setup() -> (SmolSender, UdpSocket, udp::Transmit<'static>) {
        let bind = || UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let peer = bind();
        let sock = bind();
        let socket = Arc::new(UdpSocketInner {
            inner: udp::UdpSocketState::new((&sock).into()).unwrap(),
            io: Async::new_nonblocking(sock).unwrap(),
        });
        let tx = udp::Transmit {
            destination: peer.local_addr().unwrap(),
            ecn: None,
            contents: b"retry",
            segment_size: None,
            src_ip: None,
        };
        (SmolSender::new(socket), peer, tx)
    }

    fn on_wake<T: Send + 'static>(
        f: impl Fn() -> T + Send + Sync + 'static,
    ) -> (Waker, mpsc::Receiver<T>) {
        struct Notify(Box<dyn Fn() + Send + Sync>);

        impl Wake for Notify {
            fn wake(self: Arc<Self>) {
                (self.0)();
            }
        }

        let (send, recv) = mpsc::channel();
        let notify = Notify(Box::new(move || {
            let _ = send.send(f());
        }));
        (Waker::from(Arc::new(notify)), recv)
    }

    const TIMEOUT: Duration = Duration::from_secs(5);
}
